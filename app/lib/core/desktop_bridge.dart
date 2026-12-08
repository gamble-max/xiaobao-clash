import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';

import 'ipc_client.dart';

/// Selects the default platform bridge (Android MethodChannel or Desktop `xiaobao-core` sidecar).
PlatformVpnBridge createDefaultPlatformBridge() {
  if ((Platform.isWindows || Platform.isMacOS || Platform.isLinux) &&
      !Platform.environment.containsKey('FLUTTER_TEST')) {
    return DesktopCoreBridge();
  }
  return const PlatformVpnBridge();
}

/// Pure `dart:io` desktop core controller for Windows, macOS, and Linux.
///
/// Manages persistent config/profiles/settings under standard user app-data directories,
/// launches the crash-isolated `xiaobao-core` sidecar over an open stdin pipe + token-authed
/// loopback TCP IPC, and rolls back OS system proxy automatically on stop or app exit.
class DesktopCoreBridge extends PlatformVpnBridge {
  DesktopCoreBridge();

  static const int _maxLogLines = 400;

  Process? _process;
  String? _ipcEndpoint;
  String? _lastStartError;
  final List<String> _processLogs = <String>[];

  @override
  bool get isDesktop => true;

  @override
  String? get lastStartError => _lastStartError;

  String get _sep => Platform.pathSeparator;

  Directory _dataDir() {
    String base;
    if (Platform.isWindows) {
      base = Platform.environment['APPDATA'] ??
          Platform.environment['USERPROFILE'] ??
          Directory.systemTemp.path;
      base = '$base${_sep}XiaobaoClash';
    } else if (Platform.isMacOS) {
      final home = Platform.environment['HOME'] ?? Directory.systemTemp.path;
      base = '$home/Library/Application Support/XiaobaoClash';
    } else {
      final xdg = Platform.environment['XDG_CONFIG_HOME'];
      if (xdg != null && xdg.trim().isNotEmpty) {
        base = '$xdg/xiaobao-clash';
      } else {
        final home = Platform.environment['HOME'] ?? Directory.systemTemp.path;
        base = '$home/.config/xiaobao-clash';
      }
    }
    final dir = Directory(base);
    if (!dir.existsSync()) {
      dir.createSync(recursive: true);
    }
    return dir;
  }

  File _dataFile(String name) => File('${_dataDir().path}$_sep$name');

  Directory _downloadsExportDir() {
    final home = Platform.environment['USERPROFILE'] ??
        Platform.environment['HOME'] ??
        Directory.systemTemp.path;
    final dir = Directory('$home${_sep}Downloads${_sep}XiaobaoClash');
    if (!dir.existsSync()) {
      dir.createSync(recursive: true);
    }
    return dir;
  }

  void _appendLog(String line) {
    final trimmed = line.trimRight();
    if (trimmed.isEmpty) return;
    _processLogs.add(trimmed);
    if (_processLogs.length > _maxLogLines) {
      _processLogs.removeRange(0, _processLogs.length - _maxLogLines);
    }
  }

  String? _resolveCoreBinaryPath() {
    final binName = Platform.isWindows ? 'xiaobao-core.exe' : 'xiaobao-core';
    final fromEnv = Platform.environment['XIAOBAO_CORE_BIN']?.trim();
    if (fromEnv != null && fromEnv.isNotEmpty && File(fromEnv).existsSync()) {
      return fromEnv;
    }

    final exeDir = File(Platform.resolvedExecutable).parent;
    final candidates = <String>[
      '${exeDir.path}$_sep$binName',
      if (Platform.isMacOS) ...<String>[
        '${exeDir.parent.path}${_sep}Resources$_sep$binName',
        '${exeDir.parent.path}${_sep}Helpers$_sep$binName',
      ],
      '${Directory.current.path}${_sep}core${_sep}target${_sep}release$_sep$binName',
      '${Directory.current.path}${_sep}core${_sep}target${_sep}debug$_sep$binName',
      '${Directory.current.parent.path}${_sep}core${_sep}target${_sep}release$_sep$binName',
      '${Directory.current.parent.path}${_sep}core${_sep}target${_sep}debug$_sep$binName',
    ];
    for (final candidate in candidates) {
      if (File(candidate).existsSync()) {
        return candidate;
      }
    }
    return null;
  }

  static String _generateToken() {
    final rng = Random.secure();
    final bytes = List<int>.generate(16, (_) => rng.nextInt(256));
    return bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join();
  }

  Future<RuntimeSettings> _readSettings() async {
    final raw = await loadSettingsJson();
    if (raw == null || raw.trim().isEmpty) {
      return const RuntimeSettings();
    }
    try {
      final decoded = jsonDecode(raw);
      if (decoded is Map<String, dynamic>) {
        return RuntimeSettings.fromJson(decoded);
      }
    } catch (_) {
      // Ignore corrupt local settings file; fall back to defaults.
    }
    return const RuntimeSettings();
  }

  @override
  Future<bool> startVpn() async {
    if (_process != null && _ipcEndpoint != null) {
      return true;
    }
    _lastStartError = null;

    final binPath = _resolveCoreBinaryPath();
    if (binPath == null) {
      _lastStartError =
          '未找到 xiaobao-core 核心可执行文件（请使用完整发行包或设置 XIAOBAO_CORE_BIN）';
      return false;
    }

    final settings = await _readSettings();
    final cfgFile = _dataFile('active_config.yaml');
    final settingsFile = _dataFile('settings.json');
    final token = _generateToken();

    final args = <String>[
      '--ipc-addr',
      '127.0.0.1:0',
      '--ipc-token',
      token,
      '--mixed-port',
      '${settings.mixedPort}',
      if (settings.allowLan) '--allow-lan',
      if (settings.systemProxy) '--system-proxy',
      if (settingsFile.existsSync()) ...<String>[
        '--settings',
        settingsFile.path,
      ],
      if (cfgFile.existsSync()) ...<String>['--config', cfgFile.path],
    ];

    Process proc;
    try {
      proc = await Process.start(binPath, args);
    } catch (e) {
      _lastStartError = '启动 xiaobao-core 失败: $e';
      return false;
    }

    _process = proc;
    final readyCompleter = Completer<Map<String, dynamic>>();

    utf8.decoder.bind(proc.stderr).transform(const LineSplitter()).listen(
          (line) => _appendLog('[stderr] $line'),
          onError: (_) {},
        );

    utf8.decoder.bind(proc.stdout).transform(const LineSplitter()).listen(
      (line) {
        final trimmed = line.trim();
        if (!readyCompleter.isCompleted && trimmed.startsWith('{')) {
          try {
            final decoded = jsonDecode(trimmed);
            if (decoded is Map<String, dynamic>) {
              readyCompleter.complete(decoded);
              return;
            }
          } catch (_) {
            // Fall through to log buffer if not valid JSON.
          }
        }
        _appendLog(trimmed);
      },
      onError: (Object err) {
        if (!readyCompleter.isCompleted) {
          readyCompleter.completeError(err);
        }
      },
      onDone: () {
        if (!readyCompleter.isCompleted) {
          readyCompleter.completeError(
            StateError('xiaobao-core 在返回就绪状态前提前退出'),
          );
        }
      },
    );

    unawaited(
      proc.exitCode.then((code) {
        _appendLog('[exit] xiaobao-core exited with code=$code');
        if (identical(_process, proc)) {
          _process = null;
          _ipcEndpoint = null;
        }
        if (!readyCompleter.isCompleted) {
          readyCompleter.completeError(
            StateError('xiaobao-core exited (code=$code)'),
          );
        }
      }),
    );

    try {
      final ready = await readyCompleter.future.timeout(
        const Duration(seconds: 5),
      );
      if (ready['ready'] != true) {
        _lastStartError = ready['error']?.toString() ?? 'xiaobao-core 启动失败';
        await stopVpn();
        return false;
      }
      final ipcAddr = ready['ipc_addr']?.toString().trim() ?? '';
      if (ipcAddr.isEmpty) {
        _lastStartError = 'xiaobao-core 未返回有效 IPC 地址';
        await stopVpn();
        return false;
      }
      _ipcEndpoint = 'tcp://$ipcAddr?token=$token';
      final sysWarn = ready['system_proxy_warning']?.toString();
      if (sysWarn != null && sysWarn.isNotEmpty) {
        _appendLog('[warn] system_proxy: $sysWarn');
      }
      final cfgErr = ready['config_error']?.toString();
      if (cfgErr != null && cfgErr.isNotEmpty) {
        _appendLog('[warn] config: $cfgErr');
      }
      return true;
    } catch (e) {
      final lastLog = _processLogs.isNotEmpty ? ' · ${_processLogs.last}' : '';
      _lastStartError = '核心启动失败: $e$lastLog';
      await stopVpn();
      return false;
    }
  }

  @override
  Future<bool> stopVpn() async {
    final proc = _process;
    _process = null;
    _ipcEndpoint = null;
    if (proc == null) {
      return true;
    }
    try {
      await proc.stdin.close();
    } catch (_) {
      // Ignore if stdin pipe was already closed.
    }
    try {
      await proc.exitCode.timeout(const Duration(milliseconds: 1200));
    } catch (_) {
      proc.kill(ProcessSignal.sigterm);
      try {
        await proc.exitCode.timeout(const Duration(milliseconds: 500));
      } catch (_) {
        proc.kill(ProcessSignal.sigkill);
      }
    }
    return true;
  }

  @override
  Future<bool> restartVpn() async {
    await stopVpn();
    await Future<void>.delayed(const Duration(milliseconds: 150));
    return startVpn();
  }

  @override
  Future<void> dispose() => stopVpn();

  @override
  Future<String?> getIpcSocketPath() async => _ipcEndpoint;

  @override
  Future<String?> getActiveConfigPath() async =>
      _dataFile('active_config.yaml').path;

  @override
  Future<String> saveConfigYaml(String yaml) async {
    final f = _dataFile('active_config.yaml');
    await f.writeAsString(yaml, flush: true);
    return f.path;
  }

  @override
  Future<String?> loadConfigYaml() async {
    final f = _dataFile('active_config.yaml');
    return f.existsSync() ? f.readAsString() : null;
  }

  @override
  Future<void> saveProfilesJson(String jsonStr) async {
    await _dataFile('profiles.json').writeAsString(jsonStr, flush: true);
  }

  @override
  Future<String?> loadProfilesJson() async {
    final f = _dataFile('profiles.json');
    return f.existsSync() ? f.readAsString() : null;
  }

  @override
  Future<void> saveSettingsJson(String jsonStr) async {
    await _dataFile('settings.json').writeAsString(jsonStr, flush: true);
  }

  @override
  Future<String?> loadSettingsJson() async {
    final f = _dataFile('settings.json');
    return f.existsSync() ? f.readAsString() : null;
  }

  @override
  Future<String> collectAndroidLogcat() async {
    if (_processLogs.isEmpty) {
      return '(desktop sidecar: no process stderr logs captured)';
    }
    return _processLogs.join('\n');
  }

  @override
  Future<String> exportDiagnosticLog(String content, String filename) async {
    final dir = _downloadsExportDir();
    final safeName =
        filename.replaceAll(RegExp(r'[^A-Za-z0-9._-]'), '_');
    final target = File('${dir.path}$_sep$safeName');
    await target.writeAsString(content, flush: true);
    return target.path;
  }
}
