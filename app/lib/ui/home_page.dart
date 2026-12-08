import 'package:flutter/material.dart';

import '../core/ipc_client.dart';

/// Filters proxy groups according to the user's hidden-group toggle.
List<ProxyGroupSummary> filterProxyGroups(
  List<ProxyGroupSummary> groups, {
  required bool showHidden,
}) {
  if (showHidden) {
    return List<ProxyGroupSummary>.unmodifiable(groups);
  }
  return groups.where((g) => !g.hidden).toList(growable: false);
}

/// Minimalist default Scene View displaying `:core` status, visible proxy groups
/// (with `hidden: true` groups tucked behind a sleek toggle), and one-click
/// Network Health Check (`DIAG`).
class HomePage extends StatelessWidget {
  const HomePage({
    super.key,
    required this.snapshot,
    required this.groups,
    required this.connected,
    required this.busy,
    required this.statusLine,
    required this.showHiddenGroups,
    required this.onToggleShowHidden,
    required this.onToggleVpn,
    required this.onSelectNode,
    required this.onRunDiagnostics,
    this.getLastIpcError,
    required this.onNavigateToProfiles,
    required this.onRefresh,
    this.nodeLatencies = const <String, int?>{},
    this.nodeStats = const <String, NodeTelemetry>{},
    this.testingGroup,
    this.onTestAllNodes,
    this.onTestGroupNodes,
    this.isDesktop = false,
    this.onToggleSystemProxy,
    this.onCopyProxyEnv,
  });

  final EngineStatusSnapshot? snapshot;
  final List<ProxyGroupSummary> groups;
  final bool connected;
  final bool busy;
  final String statusLine;
  final bool showHiddenGroups;
  final ValueChanged<bool> onToggleShowHidden;
  final VoidCallback onToggleVpn;
  final Future<void> Function(String group, String node) onSelectNode;
  final Future<DiagReport?> Function() onRunDiagnostics;
  final String? Function()? getLastIpcError;
  final VoidCallback onNavigateToProfiles;
  final Future<void> Function() onRefresh;
  final Map<String, int?> nodeLatencies;
  final Map<String, NodeTelemetry> nodeStats;
  final String? testingGroup;
  final Future<void> Function()? onTestAllNodes;
  final Future<void> Function(String group)? onTestGroupNodes;
  final bool isDesktop;
  final Future<void> Function(bool enabled)? onToggleSystemProxy;
  final VoidCallback? onCopyProxyEnv;

  void _openDiagnosticsSheet(BuildContext context) {
    showModalBottomSheet<void>(
      context: context,
      isScrollControlled: true,
      showDragHandle: true,
      builder: (_) => _DiagnosticsBottomSheet(
        onRunDiagnostics: onRunDiagnostics,
        getLastIpcError: getLastIpcError,
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final scheme = theme.colorScheme;
    final displayedGroups = filterProxyGroups(
      groups,
      showHidden: showHiddenGroups,
    );
    final hiddenCount = groups.where((g) => g.hidden).length;

    return RefreshIndicator(
      onRefresh: onRefresh,
      child: ListView(
        padding: const EdgeInsets.fromLTRB(16, 12, 16, 24),
        children: [
          _buildHeroCard(context, theme, scheme),
          const SizedBox(height: 16),
          Row(
            children: [
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      '场景分流',
                      style: theme.textTheme.titleMedium?.copyWith(
                        fontWeight: FontWeight.w600,
                      ),
                    ),
                    Text(
                      hiddenCount > 0 && !showHiddenGroups
                          ? '已自动隐藏 $hiddenCount 个底层自动组'
                          : '共 ${displayedGroups.length} 个策略组',
                      style: theme.textTheme.bodySmall?.copyWith(
                        color: scheme.onSurfaceVariant,
                      ),
                    ),
                  ],
                ),
              ),
              Row(
                mainAxisSize: MainAxisSize.min,
                children: [
                  Text(
                    '显示底层自动组',
                    style: theme.textTheme.labelMedium?.copyWith(
                      color: scheme.onSurfaceVariant,
                    ),
                  ),
                  const SizedBox(width: 6),
                  Switch(
                    key: const Key('toggle_hidden_groups'),
                    value: showHiddenGroups,
                    onChanged: onToggleShowHidden,
                  ),
                ],
              ),
            ],
          ),
          const SizedBox(height: 10),
          if (displayedGroups.isEmpty)
            _buildEmptyGroupsCard(theme, scheme, hiddenCount)
          else
            ...displayedGroups.map(
              (group) => Padding(
                padding: const EdgeInsets.only(bottom: 12),
                child: _SceneGroupCard(
                  group: group,
                  nodeLatencies: nodeLatencies,
                  nodeStats: nodeStats,
                  testing: testingGroup == '*' || testingGroup == group.name,
                  onSelectNode: (node) => onSelectNode(group.name, node),
                  onTestGroup: onTestGroupNodes != null
                      ? () => onTestGroupNodes!(group.name)
                      : null,
                ),
              ),
            ),
        ],
      ),
    );
  }

  Widget _buildHeroCard(
    BuildContext context,
    ThemeData theme,
    ColorScheme scheme,
  ) {
    final recovering = snapshot?.isRecovering == true;
    final badgeColor = recovering
        ? scheme.tertiary
        : (connected ? scheme.primary : scheme.outline);
    final titleText = recovering
        ? '网络切换恢复中'
        : (connected ? '核心运行中 (:core)' : '未连接');

    return Card(
      elevation: 0,
      color: connected
          ? scheme.primaryContainer.withAlpha(90)
          : scheme.surfaceContainerLow,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(20),
        side: BorderSide(
          color: connected
              ? scheme.primary.withAlpha(110)
              : scheme.outlineVariant,
        ),
      ),
      child: Padding(
        padding: const EdgeInsets.all(20),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Row(
                        children: [
                          Container(
                            width: 10,
                            height: 10,
                            decoration: BoxDecoration(
                              color: badgeColor,
                              shape: BoxShape.circle,
                            ),
                          ),
                          const SizedBox(width: 8),
                          Flexible(
                            child: Text(
                              titleText,
                              style: theme.textTheme.titleLarge?.copyWith(
                                fontWeight: FontWeight.w600,
                              ),
                            ),
                          ),
                        ],
                      ),
                      const SizedBox(height: 6),
                      Text(
                        statusLine,
                        style: theme.textTheme.bodySmall?.copyWith(
                          color: scheme.onSurfaceVariant,
                        ),
                      ),
                    ],
                  ),
                ),
                const SizedBox(width: 12),
                FilledButton.icon(
                  key: const Key('vpn_toggle_button'),
                  onPressed: busy ? null : onToggleVpn,
                  icon: Icon(
                    connected ? Icons.stop_rounded : Icons.play_arrow_rounded,
                  ),
                  label: Text(
                    connected ? '断开' : (isDesktop ? '启动代理' : '启动 VPN'),
                  ),
                ),
              ],
            ),
            const SizedBox(height: 16),
            Wrap(
              spacing: 8,
              runSpacing: 8,
              children: [
                if (isDesktop || snapshot?.isMixedMode == true)
                  _MetricPill(
                    label: 'Mixed',
                    value: snapshot?.mixedPort != null
                        ? '127.0.0.1:${snapshot!.mixedPort}'
                        : '待命 (HTTP+SOCKS5)',
                  )
                else
                  _MetricPill(
                    label: 'TUN',
                    value: snapshot?.tunFd != null
                        ? 'fd ${snapshot!.tunFd} · MTU ${snapshot!.mtu}'
                        : '待命 · MTU ${snapshot?.mtu ?? 1500}',
                  ),
                _MetricPill(
                  label: 'RX / TX 包',
                  value:
                      '${snapshot?.rxPackets ?? 0} / ${snapshot?.txPackets ?? 0}',
                ),
                _MetricPill(
                  label: '活跃流',
                  value:
                      'TCP ${snapshot?.activeTcpFlows ?? 0} · UDP ${snapshot?.activeUdpNat ?? 0}',
                ),
              ],
            ),
            const SizedBox(height: 14),
            Wrap(
              spacing: 8,
              runSpacing: 8,
              crossAxisAlignment: WrapCrossAlignment.center,
              children: [
                OutlinedButton.icon(
                  key: const Key('run_diag_button'),
                  onPressed: () => _openDiagnosticsSheet(context),
                  icon: const Icon(Icons.health_and_safety_outlined, size: 18),
                  label: const Text('网络体检'),
                ),
                if (onTestAllNodes != null)
                  OutlinedButton.icon(
                    key: const Key('test_all_nodes_button'),
                    onPressed: testingGroup != null ? null : onTestAllNodes,
                    icon: testingGroup == '*'
                        ? const SizedBox(
                            width: 15,
                            height: 15,
                            child: CircularProgressIndicator(strokeWidth: 2),
                          )
                        : const Icon(Icons.speed_rounded, size: 18),
                    label: Text(testingGroup == '*' ? '测速中...' : '全部测速'),
                  ),
                if (isDesktop && connected && onToggleSystemProxy != null)
                  FilterChip(
                    key: const Key('toggle_system_proxy_chip'),
                    avatar: Icon(
                      snapshot?.systemProxyEnabled == true
                          ? Icons.public
                          : Icons.public_off_outlined,
                      size: 16,
                    ),
                    label: const Text('系统代理'),
                    selected: snapshot?.systemProxyEnabled == true,
                    onSelected: busy ? null : (v) => onToggleSystemProxy!(v),
                  ),
                if (isDesktop && connected && onCopyProxyEnv != null)
                  ActionChip(
                    key: const Key('copy_proxy_env_chip'),
                    avatar: const Icon(Icons.terminal_rounded, size: 16),
                    label: const Text('复制终端代理'),
                    onPressed: onCopyProxyEnv,
                  ),
                if (snapshot != null)
                  Text(
                    '网络: ${snapshot!.networkKind} · 节点 ${snapshot!.loadedProxies} · 规则 ${snapshot!.loadedRules}',
                    overflow: TextOverflow.ellipsis,
                    style: theme.textTheme.labelSmall?.copyWith(
                      color: scheme.onSurfaceVariant,
                    ),
                  ),
              ],
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildEmptyGroupsCard(
    ThemeData theme,
    ColorScheme scheme,
    int hiddenCount,
  ) {
    final onlyHidden = hiddenCount > 0;
    return Card(
      elevation: 0,
      color: scheme.surfaceContainerLow,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(16),
        side: BorderSide(color: scheme.outlineVariant),
      ),
      child: Padding(
        padding: const EdgeInsets.all(20),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              onlyHidden ? '所有已加载策略组均为底层隐藏组' : '暂无可见场景组',
              style: theme.textTheme.titleSmall,
            ),
            const SizedBox(height: 6),
            Text(
              onlyHidden
                  ? '开启右上角「显示底层自动组」即可查看和调试隐藏组。'
                  : '前往「配置」页导入 Clash/Mihomo 订阅或粘贴本地 YAML 后，场景卡片将自动呈现。',
              style: theme.textTheme.bodySmall?.copyWith(
                color: scheme.onSurfaceVariant,
              ),
            ),
            if (!onlyHidden) ...[
              const SizedBox(height: 12),
              OutlinedButton.icon(
                onPressed: onNavigateToProfiles,
                icon: const Icon(Icons.download_outlined, size: 18),
                label: const Text('导入配置'),
              ),
            ],
          ],
        ),
      ),
    );
  }
}

class _MetricPill extends StatelessWidget {
  const _MetricPill({required this.label, required this.value});

  final String label;
  final String value;

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 6),
      decoration: BoxDecoration(
        color: scheme.surface.withAlpha(200),
        borderRadius: BorderRadius.circular(10),
        border: Border.all(color: scheme.outlineVariant),
      ),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          Text(
            '$label: ',
            style: Theme.of(context).textTheme.labelSmall?.copyWith(
                  color: scheme.onSurfaceVariant,
                ),
          ),
          Text(
            value,
            style: Theme.of(context).textTheme.labelSmall?.copyWith(
                  fontFamily: 'monospace',
                  fontWeight: FontWeight.w600,
                ),
          ),
        ],
      ),
    );
  }
}

class _SceneGroupCard extends StatelessWidget {
  const _SceneGroupCard({
    required this.group,
    required this.onSelectNode,
    this.nodeLatencies = const <String, int?>{},
    this.nodeStats = const <String, NodeTelemetry>{},
    this.testing = false,
    this.onTestGroup,
  });

  final ProxyGroupSummary group;
  final Future<void> Function(String node) onSelectNode;
  final Map<String, int?> nodeLatencies;
  final Map<String, NodeTelemetry> nodeStats;
  final bool testing;
  final Future<void> Function()? onTestGroup;

  String? _latencyText(String node) {
    if (nodeLatencies.containsKey(node)) {
      final ms = nodeLatencies[node];
      return ms != null ? '${ms}ms' : '超时';
    }
    final stat = nodeStats[node];
    if (stat != null && stat.ewmaRttMs > 0) {
      return '${stat.ewmaRttMs.round()}ms';
    }
    return null;
  }

  Color _latencyColor(String node, ColorScheme scheme) {
    int? ms;
    if (nodeLatencies.containsKey(node)) {
      ms = nodeLatencies[node];
      if (ms == null) return scheme.error;
    } else {
      final stat = nodeStats[node];
      if (stat != null && stat.ewmaRttMs > 0) {
        ms = stat.ewmaRttMs.round();
      }
    }
    if (ms == null) return scheme.onSurfaceVariant;
    if (ms < 250) return const Color(0xFF15803D);
    if (ms < 600) return const Color(0xFFB45309);
    return scheme.error;
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final scheme = theme.colorScheme;
    final active = group.activeProxy;
    final hasAnyData = group.proxies.any(
      (n) =>
          nodeLatencies.containsKey(n) ||
          (nodeStats[n] != null && nodeStats[n]!.ewmaRttMs > 0),
    );

    return Card(
      elevation: 0,
      color: scheme.surfaceContainerLow,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(16),
        side: BorderSide(color: scheme.outlineVariant),
      ),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                Expanded(
                  child: Row(
                    children: [
                      Flexible(
                        child: Text(
                          group.name,
                          overflow: TextOverflow.ellipsis,
                          style: theme.textTheme.titleMedium?.copyWith(
                            fontWeight: FontWeight.w600,
                          ),
                        ),
                      ),
                      const SizedBox(width: 8),
                      _TagChip(text: group.groupType),
                      if (group.hidden) ...[
                        const SizedBox(width: 6),
                        _TagChip(
                          text: 'hidden',
                          background: scheme.tertiaryContainer,
                          foreground: scheme.onTertiaryContainer,
                        ),
                      ],
                    ],
                  ),
                ),
                const SizedBox(width: 6),
                Flexible(
                  flex: 0,
                  child: Text(
                    active,
                    overflow: TextOverflow.ellipsis,
                    style: theme.textTheme.labelMedium?.copyWith(
                      color: scheme.primary,
                      fontWeight: FontWeight.w600,
                    ),
                  ),
                ),
                if (onTestGroup != null) ...[
                  const SizedBox(width: 4),
                  IconButton(
                    tooltip: '测试本组节点延迟',
                    visualDensity: VisualDensity.compact,
                    onPressed: testing ? null : onTestGroup,
                    icon: testing
                        ? const SizedBox(
                            width: 16,
                            height: 16,
                            child: CircularProgressIndicator(strokeWidth: 2),
                          )
                        : const Icon(Icons.speed_rounded, size: 18),
                  ),
                ],
              ],
            ),
            if (!hasAnyData && onTestGroup != null) ...[
              const SizedBox(height: 2),
              Text(
                '点右上角测速图标查看各节点实时延迟',
                style: theme.textTheme.labelSmall?.copyWith(
                  color: scheme.onSurfaceVariant,
                ),
              ),
            ],
            const SizedBox(height: 10),
            Wrap(
              spacing: 8,
              runSpacing: 8,
              children: group.proxies.map((node) {
                final isSelected = node == active;
                final latText = _latencyText(node);
                final latColor = _latencyColor(node, scheme);
                return ChoiceChip(
                  label: Row(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      Text(node),
                      if (latText != null) ...[
                        const SizedBox(width: 6),
                        Text(
                          latText,
                          style: theme.textTheme.labelSmall?.copyWith(
                            fontFamily: 'monospace',
                            fontWeight: FontWeight.w700,
                            color: latColor,
                          ),
                        ),
                      ],
                    ],
                  ),
                  selected: isSelected,
                  onSelected: (_) => onSelectNode(node),
                );
              }).toList(growable: false),
            ),
          ],
        ),
      ),
    );
  }
}

class _TagChip extends StatelessWidget {
  const _TagChip({
    required this.text,
    this.background,
    this.foreground,
  });

  final String text;
  final Color? background;
  final Color? foreground;

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 7, vertical: 2),
      decoration: BoxDecoration(
        color: background ?? scheme.secondaryContainer,
        borderRadius: BorderRadius.circular(6),
      ),
      child: Text(
        text,
        style: Theme.of(context).textTheme.labelSmall?.copyWith(
              color: foreground ?? scheme.onSecondaryContainer,
              fontFamily: 'monospace',
            ),
      ),
    );
  }
}

class _DiagnosticsBottomSheet extends StatefulWidget {
  const _DiagnosticsBottomSheet({
    required this.onRunDiagnostics,
    this.getLastIpcError,
  });

  final Future<DiagReport?> Function() onRunDiagnostics;
  final String? Function()? getLastIpcError;

  @override
  State<_DiagnosticsBottomSheet> createState() =>
      _DiagnosticsBottomSheetState();
}

class _DiagnosticsBottomSheetState extends State<_DiagnosticsBottomSheet> {
  bool _loading = true;
  DiagReport? _report;
  String? _errorDetail;

  @override
  void initState() {
    super.initState();
    _run();
  }

  Future<void> _run() async {
    setState(() {
      _loading = true;
      _errorDetail = null;
    });
    final res = await widget.onRunDiagnostics();
    if (!mounted) return;
    setState(() {
      _report = res;
      _errorDetail = res == null ? widget.getLastIpcError?.call() : null;
      _loading = false;
    });
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final scheme = theme.colorScheme;
    final report = _report;

    return SafeArea(
      child: Padding(
        padding: const EdgeInsets.fromLTRB(20, 4, 20, 24),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                const Icon(Icons.health_and_safety_outlined),
                const SizedBox(width: 8),
                Text(
                  '内置网络体检 (DIAG)',
                  style: theme.textTheme.titleMedium?.copyWith(
                    fontWeight: FontWeight.w600,
                  ),
                ),
                const Spacer(),
                IconButton(
                  tooltip: '重新体检',
                  onPressed: _loading ? null : _run,
                  icon: const Icon(Icons.refresh_rounded),
                ),
              ],
            ),
            const SizedBox(height: 12),
            if (_loading)
              const Padding(
                padding: EdgeInsets.symmetric(vertical: 28),
                child: Center(child: CircularProgressIndicator()),
              )
            else if (report == null)
              Container(
                width: double.infinity,
                padding: const EdgeInsets.all(14),
                decoration: BoxDecoration(
                  color: scheme.errorContainer.withAlpha(140),
                  borderRadius: BorderRadius.circular(12),
                ),
                child: Text(
                  _errorDetail != null && _errorDetail!.isNotEmpty
                      ? '网络体检未完成：$_errorDetail'
                      : '无法连接 :core UDS 接口执行 DIAG，请先启动 VPN 核心后再试。',
                  style: theme.textTheme.bodyMedium?.copyWith(
                    color: scheme.onErrorContainer,
                  ),
                ),
              )
            else ...[
              Container(
                width: double.infinity,
                padding: const EdgeInsets.all(12),
                decoration: BoxDecoration(
                  color: scheme.surfaceContainerHighest,
                  borderRadius: BorderRadius.circular(12),
                ),
                child: Text(
                  report.summary,
                  style: theme.textTheme.bodyMedium?.copyWith(
                    fontWeight: FontWeight.w500,
                  ),
                ),
              ),
              const SizedBox(height: 12),
              _DiagRow(
                title: '直连链路 (Direct)',
                ok: report.directOk,
                trailing: report.directLatencyMs != null
                    ? '${report.directLatencyMs} ms'
                    : (report.directOk ? '可达' : '不可达'),
              ),
              _DiagRow(
                title: '原生 IPv6 双栈',
                ok: report.ipv6Ok,
                trailing: report.ipv6LatencyMs != null
                    ? '${report.ipv6LatencyMs} ms'
                    : (report.ipv6Ok ? '正常' : '未就绪/降级 IPv4'),
              ),
              _DiagRow(
                title: 'Fake-IP DNS 池',
                ok: report.fakeIpOk,
                trailing: report.fakeIpSample ?? (report.fakeIpOk ? '正常' : '异常'),
              ),
              ...report.checks.map(
                (item) => _DiagRow(
                  title: item.name,
                  ok: item.ok,
                  trailing: item.latencyMs != null
                      ? '${item.latencyMs} ms'
                      : (item.detail.isNotEmpty
                          ? item.detail
                          : (item.ok ? 'OK' : 'FAIL')),
                ),
              ),
            ],
          ],
        ),
      ),
    );
  }
}

class _DiagRow extends StatelessWidget {
  const _DiagRow({
    required this.title,
    required this.ok,
    required this.trailing,
  });

  final String title;
  final bool ok;
  final String trailing;

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 6),
      child: Row(
        children: [
          Icon(
            ok ? Icons.check_circle_outline : Icons.error_outline,
            size: 20,
            color: ok ? scheme.primary : scheme.error,
          ),
          const SizedBox(width: 10),
          Expanded(child: Text(title)),
          const SizedBox(width: 8),
          Flexible(
            child: Text(
              trailing,
              maxLines: 2,
              overflow: TextOverflow.ellipsis,
              textAlign: TextAlign.end,
              style: Theme.of(context).textTheme.bodySmall?.copyWith(
                    fontFamily: 'monospace',
                    color: scheme.onSurfaceVariant,
                  ),
            ),
          ),
        ],
      ),
    );
  }
}
