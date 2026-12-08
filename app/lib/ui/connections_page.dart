import 'package:flutter/material.dart';

import '../core/ipc_client.dart';

/// Live connections list and passive `SmartSelector` telemetry view.
class ConnectionsPage extends StatefulWidget {
  const ConnectionsPage({
    super.key,
    required this.snapshot,
    required this.connectionsSnapshot,
    required this.onRefresh,
  });

  final EngineStatusSnapshot? snapshot;
  final ConnectionsSnapshot? connectionsSnapshot;
  final Future<void> Function() onRefresh;

  @override
  State<ConnectionsPage> createState() => _ConnectionsPageState();
}

class _ConnectionsPageState extends State<ConnectionsPage> {
  String _query = '';

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final scheme = theme.colorScheme;
    final snap = widget.snapshot;
    final conns = widget.connectionsSnapshot?.connections ??
        const <ConnectionEntry>[];
    final smartNodes =
        widget.connectionsSnapshot?.smartNodes ?? const <NodeTelemetry>[];

    final lower = _query.trim().toLowerCase();
    final filteredConns = lower.isEmpty
        ? conns
        : conns.where((c) {
            return c.displayHost.toLowerCase().contains(lower) ||
                c.proxy.toLowerCase().contains(lower) ||
                c.rule.toLowerCase().contains(lower) ||
                c.network.toLowerCase().contains(lower);
          }).toList(growable: false);

    return RefreshIndicator(
      onRefresh: widget.onRefresh,
      child: ListView(
        padding: const EdgeInsets.fromLTRB(16, 12, 16, 24),
        children: [
          Card(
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
                      Text(
                        '内核遥测 (:core)',
                        style: theme.textTheme.titleMedium?.copyWith(
                          fontWeight: FontWeight.w600,
                        ),
                      ),
                      const Spacer(),
                      IconButton(
                        tooltip: '刷新遥测',
                        onPressed: widget.onRefresh,
                        icon: const Icon(Icons.refresh_rounded, size: 20),
                      ),
                    ],
                  ),
                  const SizedBox(height: 6),
                  _KvRow('核心版本 / 状态',
                      '${snap?.version ?? '-'} · ${snap?.state ?? 'stopped'}'),
                  _KvRow(
                    '入站模式 / 端口',
                    snap == null
                        ? '-'
                        : (snap.isMixedMode
                            ? 'Mixed 127.0.0.1:${snap.mixedPort ?? "-"}'
                            : 'TUN fd=${snap.tunFd ?? "-"}'),
                  ),
                  _KvRow('TLS ABI 提供方', snap?.tlsProvider ?? '-'),
                  _KvRow('网络形态 / 抗断流 FSM',
                      '${snap?.networkKind ?? 'None'} · ${snap?.mobilityState ?? 'Disconnected'}'),
                  _KvRow('RX / TX 数据包',
                      '${snap?.rxPackets ?? 0} / ${snap?.txPackets ?? 0}'),
                  _KvRow('活跃 TCP / UDP NAT',
                      '${snap?.activeTcpFlows ?? 0} / ${snap?.activeUdpNat ?? 0}'),
                ],
              ),
            ),
          ),
          const SizedBox(height: 12),
          Card(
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
                  Text(
                    'SmartSelector 被动遥测',
                    style: theme.textTheme.titleMedium?.copyWith(
                      fontWeight: FontWeight.w600,
                    ),
                  ),
                  const SizedBox(height: 6),
                  if (smartNodes.isEmpty)
                    Text(
                      '被动观测就绪（0 后台偷跑流量，转发流量产生后自动统计 EWMA 吞吐与握手成功率）。',
                      style: theme.textTheme.bodySmall?.copyWith(
                        color: scheme.onSurfaceVariant,
                      ),
                    )
                  else
                    ...smartNodes.map(
                      (node) => Padding(
                        padding: const EdgeInsets.only(top: 8),
                        child: _NodeTelemetryTile(node: node),
                      ),
                    ),
                ],
              ),
            ),
          ),
          const SizedBox(height: 12),
          Card(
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
                      Text(
                        '实时连接 (${filteredConns.length})',
                        style: theme.textTheme.titleMedium?.copyWith(
                          fontWeight: FontWeight.w600,
                        ),
                      ),
                    ],
                  ),
                  const SizedBox(height: 10),
                  TextField(
                    onChanged: (v) => setState(() => _query = v),
                    decoration: const InputDecoration(
                      prefixIcon: Icon(Icons.search, size: 18),
                      hintText: '过滤域名、规则或出站节点',
                      border: OutlineInputBorder(),
                      isDense: true,
                    ),
                  ),
                  const SizedBox(height: 10),
                  if (filteredConns.isEmpty)
                    Padding(
                      padding: const EdgeInsets.symmetric(vertical: 12),
                      child: Text(
                        conns.isEmpty ? '当前无活跃连接记录' : '没有匹配的连接记录',
                        style: theme.textTheme.bodySmall?.copyWith(
                          color: scheme.onSurfaceVariant,
                        ),
                      ),
                    )
                  else
                    ...filteredConns.map(
                      (conn) => _ConnectionTile(conn: conn),
                    ),
                ],
              ),
            ),
          ),
        ],
      ),
    );
  }
}

class _KvRow extends StatelessWidget {
  const _KvRow(this.label, this.value);

  final String label;
  final String value;

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 3),
      child: Row(
        mainAxisAlignment: MainAxisAlignment.spaceBetween,
        children: [
          Text(
            label,
            style: Theme.of(context).textTheme.bodySmall?.copyWith(
                  color: scheme.onSurfaceVariant,
                ),
          ),
          const SizedBox(width: 12),
          Flexible(
            child: Text(
              value,
              overflow: TextOverflow.ellipsis,
              style: Theme.of(context).textTheme.bodySmall?.copyWith(
                    fontFamily: 'monospace',
                  ),
            ),
          ),
        ],
      ),
    );
  }
}

class _NodeTelemetryTile extends StatelessWidget {
  const _NodeTelemetryTile({required this.node});

  final NodeTelemetry node;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final scheme = theme.colorScheme;
    final ratePct = (node.successRate * 100).toStringAsFixed(0);
    return Container(
      padding: const EdgeInsets.all(10),
      decoration: BoxDecoration(
        color: scheme.surface,
        borderRadius: BorderRadius.circular(10),
        border: Border.all(color: scheme.outlineVariant),
      ),
      child: Row(
        children: [
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  node.nodeName,
                  style: theme.textTheme.bodyMedium?.copyWith(
                    fontWeight: FontWeight.w600,
                  ),
                ),
                const SizedBox(height: 2),
                Text(
                  'RTT ${node.ewmaRttMs.toStringAsFixed(0)}ms (±${node.rttJitterMs.toStringAsFixed(0)}ms) · 成功率 $ratePct%'
                  '${node.consecutiveUdpTimeouts > 0 ? ' · UDP超时 ${node.consecutiveUdpTimeouts}' : ''}',
                  style: theme.textTheme.labelSmall?.copyWith(
                    color: scheme.onSurfaceVariant,
                  ),
                ),
              ],
            ),
          ),
          Text(
            '${node.throughputMbps.toStringAsFixed(1)} Mbps',
            style: theme.textTheme.labelMedium?.copyWith(
              fontFamily: 'monospace',
              color: scheme.primary,
              fontWeight: FontWeight.w600,
            ),
          ),
        ],
      ),
    );
  }
}

class _ConnectionTile extends StatelessWidget {
  const _ConnectionTile({required this.conn});

  final ConnectionEntry conn;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final scheme = theme.colorScheme;
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 6),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Container(
            padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 2),
            decoration: BoxDecoration(
              color: conn.active
                  ? scheme.primaryContainer
                  : scheme.surfaceContainerHighest,
              borderRadius: BorderRadius.circular(6),
            ),
            child: Text(
              conn.network,
              style: theme.textTheme.labelSmall?.copyWith(
                fontFamily: 'monospace',
                color: conn.active
                    ? scheme.onPrimaryContainer
                    : scheme.onSurfaceVariant,
              ),
            ),
          ),
          const SizedBox(width: 10),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  conn.displayHost,
                  overflow: TextOverflow.ellipsis,
                  style: theme.textTheme.bodyMedium?.copyWith(
                    fontWeight: FontWeight.w500,
                  ),
                ),
                Text(
                  '${conn.rule} → ${conn.proxy}',
                  overflow: TextOverflow.ellipsis,
                  style: theme.textTheme.labelSmall?.copyWith(
                    color: scheme.onSurfaceVariant,
                  ),
                ),
              ],
            ),
          ),
          const SizedBox(width: 8),
          Text(
            '↓${formatBytes(conn.rxBytes)}\n↑${formatBytes(conn.txBytes)}',
            textAlign: TextAlign.right,
            style: theme.textTheme.labelSmall?.copyWith(
              fontFamily: 'monospace',
              color: scheme.onSurfaceVariant,
            ),
          ),
        ],
      ),
    );
  }
}
