import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:ui' show AppExitResponse;

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import 'core/desktop_bridge.dart';
import 'core/ipc_client.dart';
import 'sync/cloud_sync.dart';
import 'ui/connections_page.dart';
import 'ui/home_page.dart';
import 'ui/profiles_page.dart';
import 'ui/settings_page.dart';
import 'ui/sync_page.dart';

void main() {
  runApp(const XiaobaoClashApp());
}

class XiaobaoClashApp extends StatefulWidget {
  const XiaobaoClashApp({
    super.key,
    this.ipcClient,
    this.vpnBridge,
    this.initialSnapshot,
    this.initialGroups,
    this.enablePolling = true,
  });

  final CoreIpcClient? ipcClient;
  final PlatformVpnBridge? vpnBridge;
  final EngineStatusSnapshot? initialSnapshot;
  final List<ProxyGroupSummary>? initialGroups;
  final bool enablePolling;

  @override
  State<XiaobaoClashApp> createState() => _XiaobaoClashAppState();
}

class _XiaobaoClashAppState extends State<XiaobaoClashApp> {
  ThemeMode _themeMode = ThemeMode.system;

  void _cycleThemeMode() {
    setState(() {
      switch (_themeMode) {
        case ThemeMode.system:
          _themeMode = ThemeMode.dark;
          break;
        case ThemeMode.dark:
          _themeMode = ThemeMode.light;
          break;
        case ThemeMode.light:
          _themeMode = ThemeMode.system;
          break;
      }
    });
  }

  @override
  Widget build(BuildContext context) {
    const seed = Color(0xFF0E7490);
    return MaterialApp(
      title: 'XiaobaoClash',
      debugShowCheckedModeBanner: false,
      themeMode: _themeMode,
      theme: ThemeData(
        colorScheme: ColorScheme.fromSeed(
          seedColor: seed,
          brightness: Brightness.light,
        ),
        useMaterial3: true,
      ),
      darkTheme: ThemeData(
        colorScheme: ColorScheme.fromSeed(
          seedColor: seed,
          brightness: Brightness.dark,
        ),
        useMaterial3: true,
      ),
      home: XiaobaoShell(
        ipcClient: widget.ipcClient,
        vpnBridge: widget.vpnBridge,
        initialSnapshot: widget.initialSnapshot,
        initialGroups: widget.initialGroups,
        enablePolling: widget.enablePolling,
        themeMode: _themeMode,
        onCycleThemeMode: _cycleThemeMode,
      ),
    );
  }
}

class XiaobaoShell extends StatefulWidget {
  const XiaobaoShell({
    super.key,
    this.ipcClient,
    this.vpnBridge,
    this.initialSnapshot,
    this.initialGroups,
    this.enablePolling = true,
    this.themeMode = ThemeMode.system,
    this.onCycleThemeMode,
  });

  final CoreIpcClient? ipcClient;
  final PlatformVpnBridge? vpnBridge;
  final EngineStatusSnapshot? initialSnapshot;
  final List<ProxyGroupSummary>? initialGroups;
  final bool enablePolling;
  final ThemeMode themeMode;
  final VoidCallback? onCycleThemeMode;

  @override
  State<XiaobaoShell> createState() => _XiaobaoShellState();
}

class _XiaobaoShellState extends State<XiaobaoShell> {
  late final CoreIpcClient _ipc = widget.ipcClient ?? CoreIpcClient();
  late final PlatformVpnBridge _bridge =
      widget.vpnBridge ?? createDefaultPlatformBridge();

  AppLifecycleListener? _lifecycleListener;
  Timer? _pollTimer;
  int _navIndex = 0;
  int _missedStatusPolls = 0;
  bool _busy = false;
  bool _connected = false;
  bool _showHiddenGroups = false;
  String _statusLine = '核心待命（未连接）';

  EngineStatusSnapshot? _snapshot;
  List<ProxyGroupSummary> _groups = const <ProxyGroupSummary>[];
  ConnectionsSnapshot? _connections;
  RuntimeSettings _settings = const RuntimeSettings();
  List<String> _coreLogs = const <String>[];
  final Map<String, int?> _nodeLatencies = <String, int?>{};
  Map<String, NodeTelemetry> _nodeStats = const <String, NodeTelemetry>{};
  String? _testingGroup;

  String? _activeConfigPath;
  String _savedYaml = '';
  List<SavedProfile> _profiles = const <SavedProfile>[];
  String? _activeProfileId;
  List<String> _subscriptionUrls = const <String>[];
  List<String> _userRules = const <String>[];
  final Map<String, String> _manualSelections = <String, String>{};

  @override
  void initState() {
    super.initState();
    _snapshot = widget.initialSnapshot;
    if (widget.initialGroups != null) {
      _groups = widget.initialGroups!;
    } else if (_snapshot != null) {
      _groups = _snapshot!.visibleGroups;
    }
    if (_snapshot != null) {
      _applySnapshot(_snapshot!);
    }
    _lifecycleListener = AppLifecycleListener(
      onExitRequested: () async {
        if (_bridge.isDesktop) {
          await _bridge.stopVpn();
        }
        return AppExitResponse.exit;
      },
    );
    _bootstrap();
  }

  Future<void> _bootstrap() async {
    if (!_ipc.hasCustomTransport) {
      _ipc.socketPath ??= await _bridge.getIpcSocketPath();
    }
    await _refreshAll();
    unawaited(_loadPlatformProfileState());

    if (widget.enablePolling && mounted) {
      _pollTimer = Timer.periodic(
        const Duration(seconds: 2),
        (_) => _refreshAll(),
      );
    }
  }

  Future<void> _loadPlatformProfileState() async {
    final cfgPath = await _bridge.getActiveConfigPath();
    final yaml = await _bridge.loadConfigYaml();
    final rawProfiles = await _bridge.loadProfilesJson();
    final rawSettings = await _bridge.loadSettingsJson();

    SavedProfileStore? loadedStore;
    if (rawProfiles != null && rawProfiles.trim().isNotEmpty) {
      try {
        final decoded = jsonDecode(rawProfiles);
        if (decoded is Map<String, dynamic>) {
          loadedStore = SavedProfileStore.fromJson(decoded);
        }
      } catch (_) {
        // Ignore corrupt profiles.json; will reconstruct from active_config.yaml if present.
      }
    }

    var profiles = loadedStore?.profiles ?? const <SavedProfile>[];
    var activeId = loadedStore?.activeId;
    if (profiles.isEmpty && yaml != null && yaml.trim().isNotEmpty) {
      final migrated = SavedProfile(
        id: 'default-migrated',
        name: '默认配置',
        yaml: yaml,
        updatedAt: DateTime.now().toUtc().toIso8601String(),
      );
      profiles = <SavedProfile>[migrated];
      activeId = migrated.id;
      await _bridge.saveProfilesJson(
        jsonEncode(
          SavedProfileStore(activeId: activeId, profiles: profiles).toJson(),
        ),
      );
    }

    RuntimeSettings? loadedSettings;
    if (rawSettings != null && rawSettings.trim().isNotEmpty) {
      try {
        final decoded = jsonDecode(rawSettings);
        if (decoded is Map<String, dynamic>) {
          loadedSettings = RuntimeSettings.fromJson(decoded);
        }
      } catch (_) {
        // Ignore corrupt local settings file.
      }
    }
    if (!mounted) return;
    setState(() {
      _activeConfigPath = cfgPath;
      if (yaml != null && yaml.isNotEmpty) {
        _savedYaml = yaml;
      }
      _profiles = profiles;
      _activeProfileId = activeId;
      final urls = profiles
          .map((p) => p.url)
          .whereType<String>()
          .where((u) => u.trim().isNotEmpty)
          .toList(growable: false);
      if (urls.isNotEmpty) {
        _subscriptionUrls = urls;
      }
      if (loadedSettings != null) {
        _settings = loadedSettings;
      }
    });
    if (loadedSettings != null) {
      await _ipc.setSettings(loadedSettings);
    }
  }

  void _applySnapshot(EngineStatusSnapshot snap) {
    _snapshot = snap;
    _connected = snap.isRunning;
    if (snap.isMixedMode) {
      final sysLabel = snap.systemProxyEnabled ? ' · 系统代理已开启' : '';
      _statusLine =
          'Core v${snap.version} · ${snap.state} · Mixed 127.0.0.1:${snap.mixedPort ?? "-"}$sysLabel';
    } else {
      _statusLine =
          'Core v${snap.version} · ${snap.state} · TUN fd=${snap.tunFd ?? '-'} · MTU=${snap.mtu}';
    }
  }

  Future<void> _refreshAll() async {
    final snap = await _ipc.getStatus();
    final groupsRes = await _ipc.getGroupsWithStats();
    final fetchedGroups = groupsRes.groups;
    final conns = _navIndex == 2 ? await _ipc.getConnections() : _connections;
    final logs = _navIndex == 3 ? await _ipc.getLogs() : null;
    if (!mounted) return;
    setState(() {
      if (snap != null) {
        _missedStatusPolls = 0;
        _applySnapshot(snap);
      } else if (!_ipc.hasCustomTransport && !_busy && _connected) {
        _missedStatusPolls += 1;
        if (_missedStatusPolls >= 2) {
          _connected = false;
          _statusLine = '核心离线（${_ipc.lastError ?? "UDS 无响应"}）';
        }
      }
      if (fetchedGroups.isNotEmpty) {
        _groups = fetchedGroups;
      } else if (snap != null && snap.visibleGroups.isNotEmpty) {
        _groups = snap.visibleGroups;
      }
      if (groupsRes.nodeStats.isNotEmpty) {
        _nodeStats = <String, NodeTelemetry>{
          for (final n in groupsRes.nodeStats) n.nodeName: n,
        };
      }
      if (conns != null) {
        _connections = conns;
        if (conns.smartNodes.isNotEmpty) {
          _nodeStats = <String, NodeTelemetry>{
            ..._nodeStats,
            for (final n in conns.smartNodes) n.nodeName: n,
          };
        }
      }
      if (logs != null) {
        _coreLogs = logs;
      }
    });
  }

  Future<void> _testAllNodes() async {
    if (_testingGroup != null) return;
    setState(() => _testingGroup = '*');
    try {
      final results = await _ipc.testAllNodes();
      if (!mounted) return;
      if (results == null) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(
            content: Text('测速失败：${_ipc.lastError ?? "核心未运行或无响应"}'),
            duration: const Duration(seconds: 3),
          ),
        );
        return;
      }
      final okCount = results.values.where((v) => v != null).length;
      setState(() {
        _nodeLatencies.addAll(results);
      });
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: Text('测速完成：$okCount / ${results.length} 个节点可达'),
          duration: const Duration(seconds: 2),
        ),
      );
      await _refreshAll();
    } finally {
      if (mounted) setState(() => _testingGroup = null);
    }
  }

  Future<void> _testGroupNodes(String group) async {
    if (_testingGroup != null) return;
    setState(() => _testingGroup = group);
    try {
      final results = await _ipc.testGroupNodes(group);
      if (!mounted) return;
      if (results == null) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(
            content: Text('组「$group」测速失败：${_ipc.lastError ?? "核心未运行或无响应"}'),
            duration: const Duration(seconds: 3),
          ),
        );
        return;
      }
      final okCount = results.values.where((v) => v != null).length;
      setState(() {
        _nodeLatencies.addAll(results);
      });
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: Text('「$group」测速完成：$okCount / ${results.length} 个节点可达'),
          duration: const Duration(seconds: 2),
        ),
      );
      await _refreshAll();
    } finally {
      if (mounted) setState(() => _testingGroup = null);
    }
  }

  Future<void> _refreshCoreLogs() async {
    final logs = await _ipc.getLogs();
    if (!mounted) return;
    setState(() => _coreLogs = logs);
  }

  Future<void> _clearCoreLogs() async {
    await _ipc.clearLogs();
    if (!mounted) return;
    setState(() => _coreLogs = const <String>[]);
  }

  Future<IpcCommandResult> _applyRuntimeSettings(RuntimeSettings next) async {
    await _bridge.saveSettingsJson(jsonEncode(next.toJson()));
    if (mounted) {
      setState(() => _settings = next);
    }
    final res = await _ipc.setSettings(next);
    await _refreshCoreLogs();
    return res;
  }

  Future<void> _restartCoreVpn() async {
    if (_busy) return;
    setState(() => _busy = true);
    try {
      final restarted = await _bridge.restartVpn();
      if (!_ipc.hasCustomTransport) {
        _ipc.socketPath = await _bridge.getIpcSocketPath();
      }
      if (restarted) {
        await _ipc.setSettings(_settings);
      } else if (mounted && _bridge.lastStartError != null) {
        setState(() => _statusLine = _bridge.lastStartError!);
      }
      await _refreshAll();
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _toggleSystemProxy(bool enabled) async {
    final res = await _ipc.setSystemProxy(enabled);
    if (!mounted) return;
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(
        content: Text(res.message),
        duration: const Duration(seconds: 2),
      ),
    );
    await _refreshAll();
  }

  Future<void> _copyProxyEnv() async {
    final port = _snapshot?.mixedPort ?? _settings.mixedPort;
    final cmd = Platform.isWindows
        ? '\$env:HTTPS_PROXY="http://127.0.0.1:$port"; \$env:HTTP_PROXY="http://127.0.0.1:$port"; \$env:ALL_PROXY="socks5://127.0.0.1:$port"'
        : 'export https_proxy=http://127.0.0.1:$port http_proxy=http://127.0.0.1:$port all_proxy=socks5://127.0.0.1:$port';
    await Clipboard.setData(ClipboardData(text: cmd));
    if (!mounted) return;
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(
        content: Text('已复制终端代理环境变量 (127.0.0.1:$port)'),
        duration: const Duration(seconds: 2),
      ),
    );
  }

  Future<String> _buildFullDiagnosticLogBundle() async {
    final buf = StringBuffer();
    buf.writeln('=== XiaobaoClash Diagnostic Log Bundle ===');
    buf.writeln('Timestamp (UTC): ${DateTime.now().toUtc().toIso8601String()}');
    buf.writeln('Platform: ${Platform.operatingSystem} ${Platform.operatingSystemVersion}');
    buf.writeln('IPC Endpoint: ${_ipc.redactedSocketPath ?? "(null)"}');
    buf.writeln('Active Config Path: ${_activeConfigPath ?? "(null)"}');
    buf.writeln('Saved YAML Length: ${_savedYaml.length} bytes');
    buf.writeln('UI Connected Flag: $_connected | Status Line: $_statusLine');
    buf.writeln('Settings: ${jsonEncode(_settings.toJson())}');
    buf.writeln('');

    final rawPing = await _ipc.sendCommand('PING');
    buf.writeln('--- UDS PING ---');
    buf.writeln(rawPing ?? '(null) lastError=${_ipc.lastError}');
    buf.writeln('');

    final rawStatus = await _ipc.sendCommand('STATUS');
    buf.writeln('--- UDS STATUS ---');
    buf.writeln(rawStatus ?? '(null) lastError=${_ipc.lastError}');
    buf.writeln('');

    final rawConns = await _ipc.sendCommand('CONNECTIONS');
    buf.writeln('--- UDS CONNECTIONS ---');
    buf.writeln(rawConns ?? '(null) lastError=${_ipc.lastError}');
    buf.writeln('');

    final rawDiag = await _ipc.sendCommand(
      'DIAG',
      overrideTimeout: const Duration(seconds: 10),
    );
    buf.writeln('--- UDS DIAG ---');
    buf.writeln(rawDiag ?? '(null) lastError=${_ipc.lastError}');
    buf.writeln('');

    final logs = await _ipc.getLogs();
    if (mounted) {
      setState(() => _coreLogs = logs);
    }
    buf.writeln('--- CORE RING LOGS (${logs.length} lines) ---');
    if (logs.isEmpty) {
      buf.writeln('(empty)');
    } else {
      for (final line in logs) {
        buf.writeln(line);
      }
    }
    buf.writeln('');

    final logcat = await _bridge.collectAndroidLogcat();
    buf.writeln(
      _bridge.isDesktop
          ? '--- DESKTOP SIDECAR LOGS (last 400 lines) ---'
          : '--- ANDROID LOGCAT (last 400 lines) ---',
    );
    buf.writeln(logcat.isEmpty ? '(empty)' : logcat);
    return buf.toString();
  }

  Future<void> _toggleVpn() async {
    if (_busy) return;
    setState(() => _busy = true);
    try {
      if (_connected) {
        await _bridge.stopVpn();
        if (!_ipc.hasCustomTransport && _bridge.isDesktop) {
          _ipc.socketPath = null;
        }
        if (mounted && _bridge.isDesktop) {
          setState(() {
            _connected = false;
            _statusLine = '核心待命（未连接）';
          });
        }
      } else {
        final started = await _bridge.startVpn();
        if (!mounted) return;
        if (!started) {
          setState(
            () => _statusLine =
                _bridge.lastStartError ?? 'VPN 授权未通过或当前平台不支持本地 VpnService',
          );
          return;
        }
        if (!_ipc.hasCustomTransport) {
          _ipc.socketPath = await _bridge.getIpcSocketPath();
        }
        await _ipc.setSettings(_settings);
      }
      if (!_bridge.isDesktop) {
        await Future<void>.delayed(const Duration(milliseconds: 350));
      }
      await _refreshAll();
    } on PlatformException catch (e) {
      if (mounted) {
        setState(() => _statusLine = '核心错误: ${e.message ?? e.code}');
      }
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _selectNode(String group, String node) async {
    final res = await _ipc.selectNode(group, node);
    if (!mounted) return;
    setState(() {
      _manualSelections[group] = node;
      if (res.ok) {
        _groups = _groups
            .map((g) => g.name == group ? g.copyWith(selected: node) : g)
            .toList(growable: false);
      }
    });
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(
        content: Text(res.message),
        duration: const Duration(seconds: 2),
      ),
    );
    if (res.ok) {
      await _refreshAll();
    }
  }

  Future<void> _persistProfiles(
    List<SavedProfile> profiles,
    String? activeId,
  ) async {
    final store = SavedProfileStore(activeId: activeId, profiles: profiles);
    await _bridge.saveProfilesJson(jsonEncode(store.toJson()));
  }

  Future<IpcCommandResult> _activateProfile(SavedProfile profile) async {
    final savedPath = await _bridge.saveConfigYaml(profile.yaml);
    await _persistProfiles(_profiles, profile.id);
    if (mounted) {
      setState(() {
        _activeProfileId = profile.id;
        _savedYaml = profile.yaml;
        _activeConfigPath = savedPath;
        _nodeLatencies.clear();
      });
    }
    final res = await _ipc.reloadConfig(savedPath);
    await _refreshAll();
    return res;
  }

  Future<IpcCommandResult> _upsertProfile(
    SavedProfile profile, {
    bool activate = true,
  }) async {
    final idx = _profiles.indexWhere((p) => p.id == profile.id);
    final nextProfiles = List<SavedProfile>.from(_profiles);
    if (idx >= 0) {
      nextProfiles[idx] = profile;
    } else {
      nextProfiles.insert(0, profile);
    }
    final nextActiveId = activate ? profile.id : _activeProfileId;
    await _persistProfiles(nextProfiles, nextActiveId);

    final nextUrls = nextProfiles
        .map((p) => p.url)
        .whereType<String>()
        .where((u) => u.trim().isNotEmpty)
        .toList(growable: false);

    if (mounted) {
      setState(() {
        _profiles = List<SavedProfile>.unmodifiable(nextProfiles);
        _activeProfileId = nextActiveId;
        if (nextUrls.isNotEmpty) {
          _subscriptionUrls = nextUrls;
        }
      });
    }

    if (activate) {
      final savedPath = await _bridge.saveConfigYaml(profile.yaml);
      if (mounted) {
        setState(() {
          _savedYaml = profile.yaml;
          _activeConfigPath = savedPath;
          _nodeLatencies.clear();
        });
      }
      final res = await _ipc.reloadConfig(savedPath);
      await _refreshAll();
      return res;
    }
    return const IpcCommandResult(ok: true, message: '配置已更新');
  }

  Future<void> _deleteProfile(String profileId) async {
    final nextProfiles =
        _profiles.where((p) => p.id != profileId).toList(growable: false);
    final nextActiveId = _activeProfileId == profileId
        ? (nextProfiles.isNotEmpty ? nextProfiles.first.id : null)
        : _activeProfileId;
    await _persistProfiles(nextProfiles, nextActiveId);
    if (!mounted) return;
    setState(() {
      _profiles = nextProfiles;
      _activeProfileId = nextActiveId;
    });
  }

  Future<IpcCommandResult> _saveAndReloadConfig(
    String yaml, {
    String? sourceUrl,
  }) async {
    final savedPath = await _bridge.saveConfigYaml(yaml);
    if (mounted) {
      setState(() {
        _savedYaml = yaml;
        _activeConfigPath = savedPath;
        if (sourceUrl != null &&
            sourceUrl.isNotEmpty &&
            !_subscriptionUrls.contains(sourceUrl)) {
          _subscriptionUrls = <String>[sourceUrl, ..._subscriptionUrls];
        }
      });
    }
    final res = await _ipc.reloadConfig(savedPath);
    await _refreshAll();
    return res;
  }

  SyncBundle _buildCurrentSyncBundle() {
    return SyncBundle(
      schemaVersion: 1,
      updatedAt: DateTime.now().toUtc().toIso8601String(),
      deviceName: 'XiaobaoClash',
      subscriptionUrls: _subscriptionUrls,
      selectedNodes: Map<String, String>.unmodifiable(_manualSelections),
      userRules: _userRules,
    );
  }

  Future<void> _applyPulledSyncBundle(SyncBundle bundle) async {
    if (!mounted) return;
    setState(() {
      _subscriptionUrls = bundle.subscriptionUrls;
      _userRules = bundle.userRules;
      _manualSelections
        ..clear()
        ..addAll(bundle.selectedNodes);
    });
    for (final entry in bundle.selectedNodes.entries) {
      await _ipc.selectNode(entry.key, entry.value);
    }
    await _refreshAll();
  }

  IconData _themeIcon() {
    switch (widget.themeMode) {
      case ThemeMode.dark:
        return Icons.dark_mode_outlined;
      case ThemeMode.light:
        return Icons.light_mode_outlined;
      case ThemeMode.system:
        return Icons.brightness_auto_outlined;
    }
  }

  void _openSyncPage(BuildContext context) {
    Navigator.of(context).push<void>(
      MaterialPageRoute<void>(
        builder: (_) => Scaffold(
          appBar: AppBar(title: const Text('多设备云同步')),
          body: SyncPage(
            buildCurrentBundle: _buildCurrentSyncBundle,
            onApplyPulledBundle: _applyPulledSyncBundle,
          ),
        ),
      ),
    );
  }

  @override
  void dispose() {
    _pollTimer?.cancel();
    _lifecycleListener?.dispose();
    unawaited(_bridge.dispose());
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final pages = <Widget>[
      HomePage(
        snapshot: _snapshot,
        groups: _groups,
        connected: _connected,
        busy: _busy,
        statusLine: _statusLine,
        showHiddenGroups: _showHiddenGroups,
        onToggleShowHidden: (v) => setState(() => _showHiddenGroups = v),
        onToggleVpn: _toggleVpn,
        onSelectNode: _selectNode,
        onRunDiagnostics: _ipc.runDiagnostics,
        getLastIpcError: () => _ipc.lastError,
        onNavigateToProfiles: () => setState(() => _navIndex = 1),
        onRefresh: _refreshAll,
        nodeLatencies: _nodeLatencies,
        nodeStats: _nodeStats,
        testingGroup: _testingGroup,
        onTestAllNodes: _testAllNodes,
        onTestGroupNodes: _testGroupNodes,
        isDesktop: _bridge.isDesktop,
        onToggleSystemProxy: _bridge.isDesktop ? _toggleSystemProxy : null,
        onCopyProxyEnv: _bridge.isDesktop ? _copyProxyEnv : null,
      ),
      ProfilesPage(
        initialYaml: _savedYaml,
        activeConfigPath: _activeConfigPath,
        loadedProxies: _snapshot?.loadedProxies ?? 0,
        loadedRules: _snapshot?.loadedRules ?? 0,
        subscriptionUrls: _subscriptionUrls,
        profiles: _profiles,
        activeProfileId: _activeProfileId,
        onSaveAndReload: _saveAndReloadConfig,
        onActivateProfile: _activateProfile,
        onUpsertProfile: _upsertProfile,
        onDeleteProfile: _deleteProfile,
      ),
      ConnectionsPage(
        snapshot: _snapshot,
        connectionsSnapshot: _connections,
        onRefresh: _refreshAll,
      ),
      SettingsPage(
        settings: _settings,
        coreLogs: _coreLogs,
        onApplySettings: _applyRuntimeSettings,
        onRefreshLogs: _refreshCoreLogs,
        onClearLogs: _clearCoreLogs,
        onBuildFullLogBundle: _buildFullDiagnosticLogBundle,
        onExportLogFile: _bridge.exportDiagnosticLog,
        onRestartCore: _restartCoreVpn,
        onOpenSyncPage: () => _openSyncPage(context),
        isDesktop: _bridge.isDesktop,
      ),
    ];

    void onNavSelect(int idx) {
      setState(() => _navIndex = idx);
      if (idx == 2 || idx == 3) {
        _refreshAll();
      }
    }

    return LayoutBuilder(
      builder: (context, constraints) {
        final wideDesktop = constraints.maxWidth >= 900;
        final stack = IndexedStack(
          index: _navIndex,
          children: pages,
        );
        return Scaffold(
          appBar: AppBar(
            title: const Text('XiaobaoClash'),
            centerTitle: false,
            actions: [
              if (widget.onCycleThemeMode != null)
                IconButton(
                  tooltip: '切换明暗主题',
                  onPressed: widget.onCycleThemeMode,
                  icon: Icon(_themeIcon()),
                ),
            ],
          ),
          body: wideDesktop
              ? Row(
                  children: [
                    NavigationRail(
                      selectedIndex: _navIndex,
                      labelType: NavigationRailLabelType.all,
                      onDestinationSelected: onNavSelect,
                      destinations: const [
                        NavigationRailDestination(
                          icon: Icon(Icons.shield_outlined),
                          selectedIcon: Icon(Icons.shield),
                          label: Text('场景'),
                        ),
                        NavigationRailDestination(
                          icon: Icon(Icons.description_outlined),
                          selectedIcon: Icon(Icons.description),
                          label: Text('配置'),
                        ),
                        NavigationRailDestination(
                          icon: Icon(Icons.hub_outlined),
                          selectedIcon: Icon(Icons.hub),
                          label: Text('连接'),
                        ),
                        NavigationRailDestination(
                          icon: Icon(Icons.tune_outlined),
                          selectedIcon: Icon(Icons.tune),
                          label: Text('设置'),
                        ),
                      ],
                    ),
                    const VerticalDivider(width: 1, thickness: 1),
                    Expanded(
                      child: Center(
                        child: ConstrainedBox(
                          constraints: const BoxConstraints(maxWidth: 980),
                          child: stack,
                        ),
                      ),
                    ),
                  ],
                )
              : stack,
          bottomNavigationBar: wideDesktop
              ? null
              : NavigationBar(
                  selectedIndex: _navIndex,
                  onDestinationSelected: onNavSelect,
                  destinations: const [
                    NavigationDestination(
                      icon: Icon(Icons.shield_outlined),
                      selectedIcon: Icon(Icons.shield),
                      label: '场景',
                    ),
                    NavigationDestination(
                      icon: Icon(Icons.description_outlined),
                      selectedIcon: Icon(Icons.description),
                      label: '配置',
                    ),
                    NavigationDestination(
                      icon: Icon(Icons.hub_outlined),
                      selectedIcon: Icon(Icons.hub),
                      label: '连接',
                    ),
                    NavigationDestination(
                      icon: Icon(Icons.tune_outlined),
                      selectedIcon: Icon(Icons.tune),
                      label: '设置',
                    ),
                  ],
                ),
        );
      },
    );
  }
}
