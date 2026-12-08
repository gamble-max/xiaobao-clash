import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/services.dart';

/// Raw line-oriented IPC transport abstraction (UDS in production, injectable in tests).
typedef IpcLineTransport = Future<String?> Function(String command);

/// Summary of a Clash proxy group exposed by `:core`.
class ProxyGroupSummary {
  const ProxyGroupSummary({
    required this.name,
    required this.groupType,
    required this.hidden,
    required this.proxies,
    this.selected,
  });

  final String name;
  final String groupType;
  final bool hidden;
  final List<String> proxies;
  final String? selected;

  String get activeProxy {
    if (selected != null && selected!.isNotEmpty) {
      return selected!;
    }
    return proxies.isNotEmpty ? proxies.first : '-';
  }

  ProxyGroupSummary copyWith({
    String? name,
    String? groupType,
    bool? hidden,
    List<String>? proxies,
    String? selected,
  }) {
    return ProxyGroupSummary(
      name: name ?? this.name,
      groupType: groupType ?? this.groupType,
      hidden: hidden ?? this.hidden,
      proxies: proxies ?? this.proxies,
      selected: selected ?? this.selected,
    );
  }

  factory ProxyGroupSummary.fromJson(Map<String, dynamic> json) {
    final rawProxies = json['proxies'];
    final proxies = rawProxies is List
        ? rawProxies.map((e) => e.toString()).toList(growable: false)
        : const <String>[];
    final selectedRaw = json['selected'] ?? json['now'] ?? json['active'];
    return ProxyGroupSummary(
      name: json['name']?.toString() ?? '',
      groupType: (json['group_type'] ?? json['type'] ?? 'select').toString(),
      hidden: json['hidden'] == true,
      proxies: proxies,
      selected: selectedRaw?.toString(),
    );
  }

  Map<String, dynamic> toJson() => <String, dynamic>{
        'name': name,
        'group_type': groupType,
        'hidden': hidden,
        'selected': selected,
        'proxies': proxies,
      };
}

/// Snapshot returned by `STATUS` over local UDS / TCP IPC.
class EngineStatusSnapshot {
  const EngineStatusSnapshot({
    required this.version,
    required this.state,
    this.tunFd,
    required this.mtu,
    this.mixedPort,
    this.inboundMode = 'tun',
    this.systemProxyEnabled = false,
    this.ipcSocketPath,
    required this.rxPackets,
    required this.txPackets,
    required this.activeTcpFlows,
    required this.activeUdpNat,
    required this.tlsProvider,
    required this.networkKind,
    required this.mobilityState,
    required this.loadedProxies,
    required this.loadedRules,
    required this.visibleGroups,
  });

  final String version;
  final String state;
  final int? tunFd;
  final int mtu;
  final int? mixedPort;
  final String inboundMode;
  final bool systemProxyEnabled;
  final String? ipcSocketPath;
  final int rxPackets;
  final int txPackets;
  final int activeTcpFlows;
  final int activeUdpNat;
  final String tlsProvider;
  final String networkKind;
  final String mobilityState;
  final int loadedProxies;
  final int loadedRules;
  final List<ProxyGroupSummary> visibleGroups;

  bool get isRunning =>
      state == 'running' || state == 'handover-recovering';

  bool get isRecovering => state == 'handover-recovering';

  bool get isMixedMode => inboundMode == 'mixed' || mixedPort != null;

  factory EngineStatusSnapshot.fromJson(Map<String, dynamic> json) {
    final rawGroups = json['visible_groups'];
    final groups = rawGroups is List
        ? rawGroups
            .whereType<Map<String, dynamic>>()
            .map(ProxyGroupSummary.fromJson)
            .toList(growable: false)
        : const <ProxyGroupSummary>[];
    final parsedTunFd = _asIntOrNull(json['tun_fd']);
    final parsedMixedPort = _asIntOrNull(json['mixed_port']);
    final rawInbound = json['inbound_mode']?.toString().trim() ?? '';
    final resolvedInbound = rawInbound.isNotEmpty
        ? rawInbound
        : (parsedMixedPort != null
            ? 'mixed'
            : (parsedTunFd != null ? 'tun' : 'stopped'));

    return EngineStatusSnapshot(
      version: json['version']?.toString() ?? '0.0.0',
      state: json['state']?.toString() ?? 'stopped',
      tunFd: parsedTunFd,
      mtu: _asInt(json['mtu'], 1500),
      mixedPort: parsedMixedPort,
      inboundMode: resolvedInbound,
      systemProxyEnabled: json['system_proxy_enabled'] == true,
      ipcSocketPath: json['ipc_socket_path']?.toString(),
      rxPackets: _asInt(json['rx_packets'], 0),
      txPackets: _asInt(json['tx_packets'], 0),
      activeTcpFlows: _asInt(json['active_tcp_flows'], 0),
      activeUdpNat: _asInt(json['active_udp_nat'], 0),
      tlsProvider: json['tls_provider']?.toString() ?? '-',
      networkKind: json['network_kind']?.toString() ?? 'None',
      mobilityState: json['mobility_state']?.toString() ?? 'Disconnected',
      loadedProxies: _asInt(json['loaded_proxies'], 0),
      loadedRules: _asInt(json['loaded_rules'], 0),
      visibleGroups: groups,
    );
  }
}

/// Single diagnostic check item returned by `DIAG`.
class DiagCheckItem {
  const DiagCheckItem({
    required this.name,
    required this.ok,
    this.latencyMs,
    this.detail = '',
  });

  final String name;
  final bool ok;
  final int? latencyMs;
  final String detail;

  factory DiagCheckItem.fromJson(Map<String, dynamic> json) {
    return DiagCheckItem(
      name: json['name']?.toString() ?? 'Check',
      ok: json['ok'] == true,
      latencyMs: _asIntOrNull(json['latency_ms']),
      detail: json['detail']?.toString() ?? '',
    );
  }
}

/// Built-in network health check report returned by `DIAG`.
class DiagReport {
  const DiagReport({
    required this.directOk,
    this.directLatencyMs,
    required this.ipv6Ok,
    this.ipv6LatencyMs,
    required this.fakeIpOk,
    this.fakeIpSample,
    required this.summary,
    this.checks = const <DiagCheckItem>[],
  });

  final bool directOk;
  final int? directLatencyMs;
  final bool ipv6Ok;
  final int? ipv6LatencyMs;
  final bool fakeIpOk;
  final String? fakeIpSample;
  final String summary;
  final List<DiagCheckItem> checks;

  factory DiagReport.fromJson(Map<String, dynamic> json) {
    final rawChecks = json['checks'];
    final checks = rawChecks is List
        ? rawChecks
            .whereType<Map<String, dynamic>>()
            .map(DiagCheckItem.fromJson)
            .toList(growable: false)
        : const <DiagCheckItem>[];

    final directMap = json['direct'];
    final ipv6Map = json['ipv6'];
    final fakeIpMap = json['fake_ip'];

    final directOk = json['direct_ok'] == true ||
        (directMap is Map<String, dynamic> && directMap['ok'] == true);
    final directLatency = _asIntOrNull(json['direct_latency_ms']) ??
        (directMap is Map<String, dynamic>
            ? _asIntOrNull(directMap['latency_ms'])
            : null);

    final ipv6Ok = json['ipv6_ok'] == true ||
        (ipv6Map is Map<String, dynamic> && ipv6Map['ok'] == true);
    final ipv6Latency = _asIntOrNull(json['ipv6_latency_ms']) ??
        (ipv6Map is Map<String, dynamic>
            ? _asIntOrNull(ipv6Map['latency_ms'])
            : null);

    final fakeIpOk = json['fake_ip_ok'] == true ||
        (fakeIpMap is Map<String, dynamic> && fakeIpMap['ok'] == true);
    final fakeIpSample = json['fake_ip_sample']?.toString() ??
        (fakeIpMap is Map<String, dynamic>
            ? fakeIpMap['sample']?.toString()
            : null);

    return DiagReport(
      directOk: directOk,
      directLatencyMs: directLatency,
      ipv6Ok: ipv6Ok,
      ipv6LatencyMs: ipv6Latency,
      fakeIpOk: fakeIpOk,
      fakeIpSample: fakeIpSample,
      summary: json['summary']?.toString() ??
          (directOk && fakeIpOk ? '核心链路正常' : '检测到部分链路异常'),
      checks: checks,
    );
  }
}

/// Active or recent connection record returned by `CONNECTIONS`.
class ConnectionEntry {
  const ConnectionEntry({
    required this.id,
    required this.network,
    required this.domain,
    required this.target,
    required this.rule,
    required this.proxy,
    required this.rxBytes,
    required this.txBytes,
    required this.active,
  });

  final int id;
  final String network;
  final String domain;
  final String target;
  final String rule;
  final String proxy;
  final int rxBytes;
  final int txBytes;
  final bool active;

  String get displayHost => domain.isNotEmpty ? domain : target;

  factory ConnectionEntry.fromJson(Map<String, dynamic> json) {
    return ConnectionEntry(
      id: _asInt(json['id'], 0),
      network: (json['network'] ?? 'tcp').toString().toUpperCase(),
      domain: json['domain']?.toString() ?? '',
      target: json['target']?.toString() ?? '',
      rule: json['rule']?.toString() ?? 'MATCH',
      proxy: json['proxy']?.toString() ?? 'DIRECT',
      rxBytes: _asInt(json['rx_bytes'], 0),
      txBytes: _asInt(json['tx_bytes'], 0),
      active: json['active'] != false,
    );
  }
}

/// Passive `SmartSelector` telemetry per outbound node.
class NodeTelemetry {
  const NodeTelemetry({
    required this.nodeName,
    required this.ewmaThroughputBps,
    required this.ewmaRttMs,
    required this.rttJitterMs,
    required this.handshakeOk,
    required this.handshakeFail,
    required this.consecutiveUdpTimeouts,
  });

  final String nodeName;
  final double ewmaThroughputBps;
  final double ewmaRttMs;
  final double rttJitterMs;
  final int handshakeOk;
  final int handshakeFail;
  final int consecutiveUdpTimeouts;

  double get successRate {
    final total = handshakeOk + handshakeFail;
    return total == 0 ? 1.0 : handshakeOk / total;
  }

  double get throughputMbps => ewmaThroughputBps / 1000000.0;

  factory NodeTelemetry.fromJson(Map<String, dynamic> json) {
    return NodeTelemetry(
      nodeName: json['node_name']?.toString() ?? '-',
      ewmaThroughputBps: _asDouble(json['ewma_throughput_bps'], 0.0),
      ewmaRttMs: _asDouble(json['ewma_rtt_ms'], 0.0),
      rttJitterMs: _asDouble(json['rtt_jitter_ms'], 0.0),
      handshakeOk: _asInt(json['handshake_ok'], 0),
      handshakeFail: _asInt(json['handshake_fail'], 0),
      consecutiveUdpTimeouts: _asInt(json['consecutive_udp_timeouts'], 0),
    );
  }
}

/// Combined live connections & SmartSelector telemetry returned by `CONNECTIONS`.
class ConnectionsSnapshot {
  const ConnectionsSnapshot({
    this.connections = const <ConnectionEntry>[],
    this.smartNodes = const <NodeTelemetry>[],
  });

  final List<ConnectionEntry> connections;
  final List<NodeTelemetry> smartNodes;

  factory ConnectionsSnapshot.fromJson(Map<String, dynamic> json) {
    final rawConns = json['connections'];
    final conns = rawConns is List
        ? rawConns
            .whereType<Map<String, dynamic>>()
            .map(ConnectionEntry.fromJson)
            .toList(growable: false)
        : const <ConnectionEntry>[];

    final rawNodes = json['smart_nodes'] ?? json['nodes'];
    final nodes = rawNodes is List
        ? rawNodes
            .whereType<Map<String, dynamic>>()
            .map(NodeTelemetry.fromJson)
            .toList(growable: false)
        : const <NodeTelemetry>[];

    return ConnectionsSnapshot(connections: conns, smartNodes: nodes);
  }
}

/// Reusable named Clash YAML profile stored locally on-device (`profiles.json`).
class SavedProfile {
  const SavedProfile({
    required this.id,
    required this.name,
    this.url,
    required this.yaml,
    required this.updatedAt,
    this.proxyCount = 0,
    this.ruleCount = 0,
  });

  final String id;
  final String name;
  final String? url;
  final String yaml;
  final String updatedAt;
  final int proxyCount;
  final int ruleCount;

  SavedProfile copyWith({
    String? id,
    String? name,
    String? url,
    bool clearUrl = false,
    String? yaml,
    String? updatedAt,
    int? proxyCount,
    int? ruleCount,
  }) {
    return SavedProfile(
      id: id ?? this.id,
      name: name ?? this.name,
      url: clearUrl ? null : (url ?? this.url),
      yaml: yaml ?? this.yaml,
      updatedAt: updatedAt ?? this.updatedAt,
      proxyCount: proxyCount ?? this.proxyCount,
      ruleCount: ruleCount ?? this.ruleCount,
    );
  }

  factory SavedProfile.fromJson(Map<String, dynamic> json) {
    final rawUrl = json['url']?.toString().trim();
    return SavedProfile(
      id: json['id']?.toString() ??
          DateTime.now().microsecondsSinceEpoch.toString(),
      name: json['name']?.toString() ?? '未命名配置',
      url: (rawUrl == null || rawUrl.isEmpty) ? null : rawUrl,
      yaml: json['yaml']?.toString() ?? '',
      updatedAt: json['updated_at']?.toString() ?? '',
      proxyCount: _asInt(json['proxy_count'], 0),
      ruleCount: _asInt(json['rule_count'], 0),
    );
  }

  Map<String, dynamic> toJson() => <String, dynamic>{
        'id': id,
        'name': name,
        'url': url,
        'yaml': yaml,
        'updated_at': updatedAt,
        'proxy_count': proxyCount,
        'rule_count': ruleCount,
      };
}

/// Persisted multi-profile store (`profiles.json`).
class SavedProfileStore {
  const SavedProfileStore({
    this.activeId,
    this.profiles = const <SavedProfile>[],
  });

  final String? activeId;
  final List<SavedProfile> profiles;

  factory SavedProfileStore.fromJson(Map<String, dynamic> json) {
    final raw = json['profiles'];
    final list = raw is List
        ? raw
            .whereType<Map<String, dynamic>>()
            .map(SavedProfile.fromJson)
            .toList(growable: false)
        : const <SavedProfile>[];
    return SavedProfileStore(
      activeId: json['active_id']?.toString(),
      profiles: list,
    );
  }

  Map<String, dynamic> toJson() => <String, dynamic>{
        'active_id': activeId,
        'profiles': profiles.map((p) => p.toJson()).toList(growable: false),
      };
}

/// Groups + per-node telemetry snapshot returned by `GROUPS`.
class GroupsWithStats {
  const GroupsWithStats({
    this.groups = const <ProxyGroupSummary>[],
    this.nodeStats = const <NodeTelemetry>[],
  });

  final List<ProxyGroupSummary> groups;
  final List<NodeTelemetry> nodeStats;
}

/// Adjustable runtime settings synchronized between Flutter UI and `:core`.
class RuntimeSettings {
  const RuntimeSettings({
    this.logLevel = 'info',
    this.mtu = 1500,
    this.ipv6Mode = 'prefer-v6',
    this.fakeIpEnabled = true,
    this.snifferEnabled = true,
    this.mixedPort = 7890,
    this.allowLan = false,
    this.systemProxy = true,
    this.diagTcpTarget = 'www.baidu.com:443',
    this.diagHttpUrl = 'http://connect.rom.miui.com/generate_204',
    this.diagIpv6Target = '[2400:3200::1]:53',
    this.diagTimeoutMs = 2500,
  });

  final String logLevel;
  final int mtu;
  final String ipv6Mode;
  final bool fakeIpEnabled;
  final bool snifferEnabled;
  final int mixedPort;
  final bool allowLan;
  final bool systemProxy;
  final String diagTcpTarget;
  final String diagHttpUrl;
  final String diagIpv6Target;
  final int diagTimeoutMs;

  RuntimeSettings copyWith({
    String? logLevel,
    int? mtu,
    String? ipv6Mode,
    bool? fakeIpEnabled,
    bool? snifferEnabled,
    int? mixedPort,
    bool? allowLan,
    bool? systemProxy,
    String? diagTcpTarget,
    String? diagHttpUrl,
    String? diagIpv6Target,
    int? diagTimeoutMs,
  }) {
    return RuntimeSettings(
      logLevel: logLevel ?? this.logLevel,
      mtu: mtu ?? this.mtu,
      ipv6Mode: ipv6Mode ?? this.ipv6Mode,
      fakeIpEnabled: fakeIpEnabled ?? this.fakeIpEnabled,
      snifferEnabled: snifferEnabled ?? this.snifferEnabled,
      mixedPort: mixedPort ?? this.mixedPort,
      allowLan: allowLan ?? this.allowLan,
      systemProxy: systemProxy ?? this.systemProxy,
      diagTcpTarget: diagTcpTarget ?? this.diagTcpTarget,
      diagHttpUrl: diagHttpUrl ?? this.diagHttpUrl,
      diagIpv6Target: diagIpv6Target ?? this.diagIpv6Target,
      diagTimeoutMs: diagTimeoutMs ?? this.diagTimeoutMs,
    );
  }

  factory RuntimeSettings.fromJson(Map<String, dynamic> json) {
    var diagTcp = json['diag_tcp_target']?.toString().trim() ?? '';
    if (diagTcp.isEmpty ||
        diagTcp == '223.5.5.5:53' ||
        diagTcp == '223.5.5.5:443') {
      diagTcp = 'www.baidu.com:443';
    }
    return RuntimeSettings(
      logLevel: json['log_level']?.toString() ?? 'info',
      mtu: _asInt(json['mtu'], 1500),
      ipv6Mode: json['ipv6_mode']?.toString() ?? 'prefer-v6',
      fakeIpEnabled: json['fake_ip_enabled'] != false,
      snifferEnabled: json['sniffer_enabled'] != false,
      mixedPort: _asInt(json['mixed_port'], 7890),
      allowLan: json['allow_lan'] == true,
      systemProxy: json['system_proxy'] != false,
      diagTcpTarget: diagTcp,
      diagHttpUrl: json['diag_http_url']?.toString() ??
          'http://connect.rom.miui.com/generate_204',
      diagIpv6Target:
          json['diag_ipv6_target']?.toString() ?? '[2400:3200::1]:53',
      diagTimeoutMs: _asInt(json['diag_timeout_ms'], 2500),
    );
  }

  Map<String, dynamic> toJson() => <String, dynamic>{
        'log_level': logLevel,
        'mtu': mtu,
        'ipv6_mode': ipv6Mode,
        'fake_ip_enabled': fakeIpEnabled,
        'sniffer_enabled': snifferEnabled,
        'mixed_port': mixedPort,
        'allow_lan': allowLan,
        'system_proxy': systemProxy,
        'diag_tcp_target': diagTcpTarget,
        'diag_http_url': diagHttpUrl,
        'diag_ipv6_target': diagIpv6Target,
        'diag_timeout_ms': diagTimeoutMs,
      };
}

/// Result of a control command (`SELECT`, `RELOAD`, `PING`).
class IpcCommandResult {
  const IpcCommandResult({
    required this.ok,
    this.message = '',
    this.raw,
  });

  final bool ok;
  final String message;
  final Map<String, dynamic>? raw;
}

/// Platform MethodChannel bridge to Android `MainActivity` / `:core` service
/// (subclassed by `DesktopCoreBridge` on Windows / macOS / Linux).
class PlatformVpnBridge {
  const PlatformVpnBridge({
    MethodChannel channel = const MethodChannel('org.xiaobaoclash.app/vpn'),
  }) : _channel = channel;

  final MethodChannel _channel;

  bool get isDesktop => false;
  String? get lastStartError => null;

  Future<void> dispose() async {}

  Future<bool> startVpn() async {
    try {
      final ok = await _channel.invokeMethod<bool>('startVpn');
      return ok ?? false;
    } on MissingPluginException {
      return false;
    }
  }

  Future<bool> stopVpn() async {
    try {
      final ok = await _channel.invokeMethod<bool>('stopVpn');
      return ok ?? false;
    } on MissingPluginException {
      return false;
    }
  }

  Future<bool> restartVpn() async {
    try {
      final ok = await _channel.invokeMethod<bool>('restartVpn');
      return ok ?? false;
    } on MissingPluginException {
      return false;
    }
  }

  Future<void> saveSettingsJson(String jsonStr) async {
    try {
      await _channel.invokeMethod<String>('saveSettingsJson', jsonStr);
      return;
    } on MissingPluginException {
      // Fall through on non-Android platforms.
    }
    if (!Platform.environment.containsKey('FLUTTER_TEST')) {
      final fallback = File(
        '${Directory.systemTemp.path}${Platform.pathSeparator}xiaobao_settings.json',
      );
      fallback.writeAsStringSync(jsonStr, flush: true);
    }
  }

  Future<String?> loadSettingsJson() async {
    try {
      return await _channel.invokeMethod<String>('loadSettingsJson');
    } on MissingPluginException {
      if (Platform.environment.containsKey('FLUTTER_TEST')) {
        return null;
      }
      final fallback = File(
        '${Directory.systemTemp.path}${Platform.pathSeparator}xiaobao_settings.json',
      );
      if (fallback.existsSync()) {
        return fallback.readAsStringSync();
      }
      return null;
    }
  }

  Future<String> collectAndroidLogcat() async {
    try {
      final out = await _channel.invokeMethod<String>('collectAndroidLogcat');
      return out ?? '';
    } on MissingPluginException {
      return '(non-Android platform: no Android logcat)';
    } catch (e) {
      return '(collectAndroidLogcat failed: $e)';
    }
  }

  Future<String> exportDiagnosticLog(String content, String filename) async {
    try {
      final saved = await _channel.invokeMethod<String>(
        'exportDiagnosticLog',
        <String, String>{'content': content, 'filename': filename},
      );
      if (saved != null && saved.isNotEmpty) {
        return saved;
      }
    } on MissingPluginException {
      // Fall through to temp directory on desktop/test platforms.
    }
    final fallbackPath =
        '${Directory.systemTemp.path}${Platform.pathSeparator}$filename';
    if (!Platform.environment.containsKey('FLUTTER_TEST')) {
      File(fallbackPath).writeAsStringSync(content, flush: true);
    }
    return fallbackPath;
  }

  Future<String?> getIpcSocketPath() async {
    try {
      return await _channel.invokeMethod<String>('getIpcSocketPath');
    } on MissingPluginException {
      return null;
    }
  }

  Future<String?> getActiveConfigPath() async {
    try {
      return await _channel.invokeMethod<String>('getActiveConfigPath');
    } on MissingPluginException {
      return null;
    }
  }

  /// Persists Clash YAML into `active_config.yaml` and returns the absolute file path.
  /// Falls back to a local directory on desktop platforms when the Android plugin is absent.
  Future<String> saveConfigYaml(String yaml) async {
    try {
      final path = await _channel.invokeMethod<String>('saveConfigYaml', yaml);
      if (path != null && path.isNotEmpty) {
        return path;
      }
    } on MissingPluginException {
      // Fall through to local file persistence on non-Android platforms.
    }
    final fallbackPath =
        '${Directory.systemTemp.path}${Platform.pathSeparator}xiaobao_active_config.yaml';
    if (!Platform.environment.containsKey('FLUTTER_TEST')) {
      File(fallbackPath).writeAsStringSync(yaml, flush: true);
    }
    return fallbackPath;
  }

  /// Loads persisted `active_config.yaml` content if present.
  Future<String?> loadConfigYaml() async {
    try {
      return await _channel.invokeMethod<String>('loadConfigYaml');
    } on MissingPluginException {
      if (Platform.environment.containsKey('FLUTTER_TEST')) {
        return null;
      }
      final fallback = File(
        '${Directory.systemTemp.path}${Platform.pathSeparator}xiaobao_active_config.yaml',
      );
      if (fallback.existsSync()) {
        return fallback.readAsStringSync();
      }
      return null;
    }
  }

  Future<void> saveProfilesJson(String jsonStr) async {
    try {
      await _channel.invokeMethod<String>('saveProfilesJson', jsonStr);
      return;
    } on MissingPluginException {
      // Fall through on non-Android platforms.
    }
    if (!Platform.environment.containsKey('FLUTTER_TEST')) {
      final fallback = File(
        '${Directory.systemTemp.path}${Platform.pathSeparator}xiaobao_profiles.json',
      );
      fallback.writeAsStringSync(jsonStr, flush: true);
    }
  }

  Future<String?> loadProfilesJson() async {
    try {
      return await _channel.invokeMethod<String>('loadProfilesJson');
    } on MissingPluginException {
      if (Platform.environment.containsKey('FLUTTER_TEST')) {
        return null;
      }
      final fallback = File(
        '${Directory.systemTemp.path}${Platform.pathSeparator}xiaobao_profiles.json',
      );
      if (fallback.existsSync()) {
        return fallback.readAsStringSync();
      }
      return null;
    }
  }
}

/// Pure `dart:io` Unix Domain Socket JSON-line client for `:core`.
///
/// Supported wire commands (1 newline-terminated command per connection):
/// - `PING`
/// - `STATUS`
/// - `GROUPS`
/// - `SELECT {"group":"<group>","node":"<node>"}`
/// - `RELOAD <yaml_path>`
/// - `DIAG`
/// - `CONNECTIONS`
class CoreIpcClient {
  CoreIpcClient({
    this.socketPath,
    this.timeout = const Duration(milliseconds: 900),
    IpcLineTransport? transport,
  }) : _transport = transport;

  String? socketPath;
  final Duration timeout;
  final IpcLineTransport? _transport;
  String? _lastError;

  bool get hasCustomTransport => _transport != null;
  String? get lastError => _lastError;

  /// Returns [socketPath] with any `token` query parameter stripped for safe display/export.
  String? get redactedSocketPath {
    final path = socketPath;
    if (path == null || !path.startsWith('tcp://')) {
      return path;
    }
    final uri = Uri.tryParse(path);
    if (uri == null || uri.host.isEmpty || uri.port <= 0) {
      return path;
    }
    final hostDisplay = uri.host.contains(':') ? '[${uri.host}]' : uri.host;
    return 'tcp://$hostDisplay:${uri.port}';
  }

  /// Formats a `SELECT` command safely for arbitrary UTF-8/space group & node names.
  static String formatSelectCommand(String group, String node) {
    final payload = jsonEncode(<String, String>{'group': group, 'node': node});
    return 'SELECT $payload';
  }

  /// Formats a `RELOAD` command stripping any newline characters for protocol safety.
  static String formatReloadCommand(String yamlPath) {
    final clean = yamlPath.replaceAll(RegExp(r'[\r\n]+'), '').trim();
    return 'RELOAD $clean';
  }

  Future<String?> sendCommand(String command, {Duration? overrideTimeout}) async {
    final customTransport = _transport;
    if (customTransport != null) {
      try {
        final res = await customTransport(command);
        _lastError = res == null ? '自定义传输返回空响应' : null;
        return res;
      } catch (e) {
        _lastError = '自定义传输异常: $e';
        return null;
      }
    }

    final path = socketPath;
    if (path == null || path.isEmpty) {
      _lastError = 'IPC Socket 路径尚未就绪';
      return null;
    }

    final isTcp = path.startsWith('tcp://');
    if (!isTcp && Platform.isWindows) {
      _lastError = 'Windows 端 UDS 未启用';
      return null;
    }

    final effectiveTimeout = overrideTimeout ?? timeout;
    Socket? sock;
    try {
      var wireCommand = command;
      if (isTcp) {
        final uri = Uri.tryParse(path);
        if (uri == null || uri.host.isEmpty || uri.port <= 0) {
          _lastError = 'TCP IPC 地址无效: $redactedSocketPath';
          return null;
        }
        final tok = uri.queryParameters['token'];
        if (tok != null && tok.isNotEmpty && !command.startsWith('AUTH ')) {
          wireCommand = 'AUTH $tok $command';
        }
        sock = await Socket.connect(
          uri.host,
          uri.port,
          timeout: const Duration(seconds: 2),
        );
      } else {
        sock = await Socket.connect(
          InternetAddress(path, type: InternetAddressType.unix),
          0,
          timeout: const Duration(seconds: 2),
        );
      }
      sock.add(utf8.encode('$wireCommand\n'));
      await sock.flush();

      final bytes = <int>[];
      final completer = Completer<String?>();
      late final StreamSubscription<List<int>> sub;
      sub = sock.listen(
        (chunk) {
          final nl = chunk.indexOf(10); // '\n'
          if (nl >= 0) {
            bytes.addAll(chunk.sublist(0, nl));
            if (!completer.isCompleted) {
              completer.complete(utf8.decode(bytes, allowMalformed: true).trim());
            }
            unawaited(sub.cancel());
          } else {
            bytes.addAll(chunk);
          }
        },
        onError: (Object err) {
          if (!completer.isCompleted) {
            completer.completeError(err);
          }
        },
        onDone: () {
          if (!completer.isCompleted) {
            if (bytes.isEmpty) {
              completer.complete(null);
            } else {
              completer.complete(utf8.decode(bytes, allowMalformed: true).trim());
            }
          }
        },
        cancelOnError: true,
      );

      final line = await completer.future.timeout(
        effectiveTimeout,
        onTimeout: () {
          unawaited(sub.cancel());
          throw TimeoutException('IPC $command timeout', effectiveTimeout);
        },
      );
      if (line == null || line.isEmpty) {
        _lastError = '核心关闭了 $command 连接 (0 字节 EOF)';
        return null;
      }
      _lastError = null;
      return line;
    } on TimeoutException {
      _lastError = '命令 $command 响应超时 (${effectiveTimeout.inSeconds}s)';
      return null;
    } on SocketException catch (e) {
      _lastError = 'UDS 连接失败: ${e.message}';
      return null;
    } catch (e) {
      _lastError = 'IPC 通信异常 ($command): $e';
      return null;
    } finally {
      try {
        await sock?.close();
      } catch (_) {
        // Ignore close errors on already-terminated peer sockets.
      }
    }
  }

  Future<bool> ping() async {
    final line = await sendCommand('PING');
    final map = _decodeObject(line);
    return map != null && map['ok'] == true;
  }

  Future<EngineStatusSnapshot?> getStatus() async {
    final line = await sendCommand('STATUS');
    final map = _decodeObject(line);
    if (map == null || map.containsKey('error')) {
      return null;
    }
    return EngineStatusSnapshot.fromJson(map);
  }

  Future<List<ProxyGroupSummary>> getGroups() async {
    final res = await getGroupsWithStats();
    return res.groups;
  }

  Future<GroupsWithStats> getGroupsWithStats() async {
    final line = await sendCommand('GROUPS');
    if (line == null || line.trim().isEmpty) {
      return const GroupsWithStats();
    }
    try {
      final decoded = jsonDecode(line);
      if (decoded is List) {
        return GroupsWithStats(
          groups: decoded
              .whereType<Map<String, dynamic>>()
              .map(ProxyGroupSummary.fromJson)
              .toList(growable: false),
        );
      }
      if (decoded is Map<String, dynamic>) {
        final list = decoded['groups'];
        final groups = list is List
            ? list
                .whereType<Map<String, dynamic>>()
                .map(ProxyGroupSummary.fromJson)
                .toList(growable: false)
            : const <ProxyGroupSummary>[];
        final rawStats = decoded['node_stats'];
        final stats = rawStats is List
            ? rawStats
                .whereType<Map<String, dynamic>>()
                .map(NodeTelemetry.fromJson)
                .toList(growable: false)
            : const <NodeTelemetry>[];
        return GroupsWithStats(groups: groups, nodeStats: stats);
      }
    } catch (_) {
      // Fall through cleanly on malformed response.
    }
    return const GroupsWithStats();
  }

  /// Actively probes latency (ms) of all loaded proxy nodes via `:core` (`TEST_ALL`).
  /// Returns `nodeName -> latencyMs` (`null` means timeout/unreachable), or `null` if IPC failed.
  Future<Map<String, int?>?> testAllNodes() async {
    final line = await sendCommand(
      'TEST_ALL',
      overrideTimeout: const Duration(seconds: 20),
    );
    return _parseLatencyResults(line);
  }

  /// Actively probes latency (ms) of all nodes inside [group] via `:core` (`TEST_GROUP`).
  Future<Map<String, int?>?> testGroupNodes(String group) async {
    final clean = group.replaceAll(RegExp(r'[\r\n]+'), '').trim();
    final line = await sendCommand(
      'TEST_GROUP $clean',
      overrideTimeout: const Duration(seconds: 15),
    );
    return _parseLatencyResults(line);
  }

  static Map<String, int?>? _parseLatencyResults(String? line) {
    final map = _decodeObject(line);
    if (map == null || map['ok'] != true) {
      return null;
    }
    final raw = map['results'];
    if (raw is! Map) {
      return const <String, int?>{};
    }
    final out = <String, int?>{};
    raw.forEach((key, value) {
      out[key.toString()] = _asIntOrNull(value);
    });
    return out;
  }

  Future<IpcCommandResult> selectNode(String group, String node) async {
    final line = await sendCommand(formatSelectCommand(group, node));
    final map = _decodeObject(line);
    if (map == null) {
      return const IpcCommandResult(ok: false, message: '核心未连接或无响应');
    }
    if (map['ok'] == true) {
      return IpcCommandResult(ok: true, message: '已切换 $group → $node', raw: map);
    }
    return IpcCommandResult(
      ok: false,
      message: map['error']?.toString() ?? '切换失败',
      raw: map,
    );
  }

  Future<IpcCommandResult> reloadConfig(String yamlPath) async {
    final line = await sendCommand(
      formatReloadCommand(yamlPath),
      overrideTimeout: const Duration(seconds: 4),
    );
    final map = _decodeObject(line);
    if (map == null) {
      return const IpcCommandResult(ok: false, message: '配置已保存（核心未运行，将在下次启动生效）');
    }
    if (map['ok'] == true) {
      return IpcCommandResult(ok: true, message: '核心配置热重载成功', raw: map);
    }
    return IpcCommandResult(
      ok: false,
      message: map['error']?.toString() ?? '核心热重载失败',
      raw: map,
    );
  }

  Future<DiagReport?> runDiagnostics() async {
    final line = await sendCommand(
      'DIAG',
      overrideTimeout: const Duration(seconds: 10),
    );
    final map = _decodeObject(line);
    if (map == null) {
      final baseErr = _lastError ?? 'DIAG 返回为空或非 JSON 格式';
      final alive = await ping();
      _lastError = '$baseErr（核心 PING: ${alive ? "在线" : "离线/已重启"}）';
      return null;
    }
    if (map.containsKey('error')) {
      _lastError = '核心返回错误: ${map['error']}';
      return null;
    }
    return DiagReport.fromJson(map);
  }

  Future<ConnectionsSnapshot?> getConnections() async {
    final line = await sendCommand('CONNECTIONS');
    final map = _decodeObject(line);
    if (map == null || map.containsKey('error')) {
      return null;
    }
    return ConnectionsSnapshot.fromJson(map);
  }

  Future<List<String>> getLogs() async {
    final line = await sendCommand(
      'LOGS',
      overrideTimeout: const Duration(seconds: 3),
    );
    final map = _decodeObject(line);
    if (map == null) {
      return const <String>[];
    }
    final raw = map['lines'];
    if (raw is List) {
      return raw.map((e) => e.toString()).toList(growable: false);
    }
    return const <String>[];
  }

  Future<bool> clearLogs() async {
    final line = await sendCommand('CLEAR_LOGS');
    final map = _decodeObject(line);
    return map != null && map['ok'] == true;
  }

  Future<RuntimeSettings?> getSettings() async {
    final line = await sendCommand('GET_SETTINGS');
    final map = _decodeObject(line);
    if (map == null || map['settings'] is! Map<String, dynamic>) {
      return null;
    }
    return RuntimeSettings.fromJson(map['settings'] as Map<String, dynamic>);
  }

  Future<IpcCommandResult> setSettings(RuntimeSettings settings) async {
    final payload = jsonEncode(settings.toJson());
    final line = await sendCommand(
      'SET_SETTINGS $payload',
      overrideTimeout: const Duration(seconds: 3),
    );
    final map = _decodeObject(line);
    if (map == null) {
      return const IpcCommandResult(
        ok: false,
        message: '设置已本地保存（核心未运行，将在下次启动时生效）',
      );
    }
    if (map['ok'] == true) {
      return const IpcCommandResult(ok: true, message: '设置已保存并热同步至 :core');
    }
    return IpcCommandResult(
      ok: false,
      message: map['error']?.toString() ?? '设置同步失败',
      raw: map,
    );
  }

  Future<IpcCommandResult> setSystemProxy(bool enabled) async {
    final payload = jsonEncode(<String, bool>{'enabled': enabled});
    final line = await sendCommand(
      'SYSTEM_PROXY $payload',
      overrideTimeout: const Duration(seconds: 3),
    );
    final map = _decodeObject(line);
    if (map == null) {
      return IpcCommandResult(
        ok: false,
        message: _lastError ?? '系统代理切换失败（核心未运行）',
      );
    }
    if (map['ok'] == true) {
      return IpcCommandResult(
        ok: true,
        message: enabled ? '已开启 OS 系统代理' : '已关闭系统代理（本地端口保持监听）',
        raw: map,
      );
    }
    return IpcCommandResult(
      ok: false,
      message: map['error']?.toString() ?? '系统代理切换失败',
      raw: map,
    );
  }

  static Map<String, dynamic>? _decodeObject(String? line) {
    if (line == null || line.trim().isEmpty) {
      return null;
    }
    try {
      final decoded = jsonDecode(line);
      return decoded is Map<String, dynamic> ? decoded : null;
    } catch (_) {
      return null;
    }
  }
}

/// Pure `dart:io` subscription YAML downloader using Clash/Mihomo User-Agent.
Future<String> fetchSubscriptionYaml(
  String url, {
  HttpClient Function()? clientFactory,
  Duration timeout = const Duration(seconds: 15),
}) async {
  final uri = Uri.tryParse(url.trim());
  if (uri == null || !uri.hasScheme || (uri.scheme != 'http' && uri.scheme != 'https')) {
    throw const FormatException('订阅链接必须为有效的 http/https 地址');
  }
  final client = (clientFactory ?? HttpClient.new)()
    ..connectionTimeout = timeout;
  try {
    final req = await client.getUrl(uri).timeout(timeout);
    req.headers.set(HttpHeaders.userAgentHeader, 'clash-verge/v1.7.7 mihomo/1.18');
    req.headers.set(HttpHeaders.acceptHeader, 'text/yaml, text/plain, */*');
    final res = await req.close().timeout(timeout);
    final body = await utf8.decoder.bind(res).join().timeout(timeout);
    if (res.statusCode < 200 || res.statusCode >= 300) {
      throw HttpException('订阅拉取失败 (HTTP ${res.statusCode})');
    }
    if (body.trim().isEmpty) {
      throw const FormatException('订阅返回内容为空');
    }
    return body;
  } finally {
    client.close(force: true);
  }
}

/// Formats byte counts cleanly for UI display.
String formatBytes(int bytes) {
  if (bytes < 1024) return '$bytes B';
  if (bytes < 1024 * 1024) return '${(bytes / 1024).toStringAsFixed(1)} KB';
  if (bytes < 1024 * 1024 * 1024) {
    return '${(bytes / (1024 * 1024)).toStringAsFixed(1)} MB';
  }
  return '${(bytes / (1024 * 1024 * 1024)).toStringAsFixed(2)} GB';
}

int _asInt(dynamic value, int fallback) {
  if (value is int) return value;
  if (value is num) return value.toInt();
  if (value is String) return int.tryParse(value) ?? fallback;
  return fallback;
}

int? _asIntOrNull(dynamic value) {
  if (value == null) return null;
  if (value is int) return value;
  if (value is num) return value.toInt();
  if (value is String) return int.tryParse(value);
  return null;
}

double _asDouble(dynamic value, double fallback) {
  if (value is double) return value;
  if (value is num) return value.toDouble();
  if (value is String) return double.tryParse(value) ?? fallback;
  return fallback;
}
