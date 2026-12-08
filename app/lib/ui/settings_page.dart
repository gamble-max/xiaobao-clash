import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../core/ipc_client.dart';

/// Minimalist Settings & Diagnostic Log Export view.
///
/// Allows users to tune core runtime parameters (log level, IPv6 policy, MTU,
/// Fake-IP, Sniffer, DIAG targets) and download or copy a complete diagnostic
/// log bundle (core ring-buffer logs + UDS telemetry + Android logcat).
class SettingsPage extends StatefulWidget {
  const SettingsPage({
    super.key,
    required this.settings,
    required this.coreLogs,
    required this.onApplySettings,
    required this.onRefreshLogs,
    required this.onClearLogs,
    required this.onBuildFullLogBundle,
    required this.onExportLogFile,
    required this.onRestartCore,
    this.onOpenSyncPage,
    this.isDesktop = false,
  });

  final RuntimeSettings settings;
  final List<String> coreLogs;
  final Future<IpcCommandResult> Function(RuntimeSettings next) onApplySettings;
  final Future<void> Function() onRefreshLogs;
  final Future<void> Function() onClearLogs;
  final Future<String> Function() onBuildFullLogBundle;
  final Future<String> Function(String content, String filename)
      onExportLogFile;
  final Future<void> Function() onRestartCore;
  final VoidCallback? onOpenSyncPage;
  final bool isDesktop;

  @override
  State<SettingsPage> createState() => _SettingsPageState();
}

class _SettingsPageState extends State<SettingsPage> {
  late String _logLevel = widget.settings.logLevel;
  late int _mtu = widget.settings.mtu;
  late String _ipv6Mode = widget.settings.ipv6Mode;
  late bool _fakeIpEnabled = widget.settings.fakeIpEnabled;
  late bool _snifferEnabled = widget.settings.snifferEnabled;
  late bool _allowLan = widget.settings.allowLan;
  late bool _systemProxy = widget.settings.systemProxy;

  late final TextEditingController _mixedPortCtrl =
      TextEditingController(text: widget.settings.mixedPort.toString());
  late final TextEditingController _diagTcpCtrl =
      TextEditingController(text: widget.settings.diagTcpTarget);
  late final TextEditingController _diagHttpCtrl =
      TextEditingController(text: widget.settings.diagHttpUrl);
  late final TextEditingController _diagIpv6Ctrl =
      TextEditingController(text: widget.settings.diagIpv6Target);
  late final TextEditingController _diagTimeoutCtrl =
      TextEditingController(text: widget.settings.diagTimeoutMs.toString());

  bool _exporting = false;
  bool _saving = false;
  Timer? _statusTimer;
  String? _statusMessage;
  bool _statusIsError = false;

  @override
  void didUpdateWidget(covariant SettingsPage oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.settings != widget.settings && !_saving) {
      _logLevel = widget.settings.logLevel;
      _mtu = widget.settings.mtu;
      _ipv6Mode = widget.settings.ipv6Mode;
      _fakeIpEnabled = widget.settings.fakeIpEnabled;
      _snifferEnabled = widget.settings.snifferEnabled;
      _allowLan = widget.settings.allowLan;
      _systemProxy = widget.settings.systemProxy;
      _mixedPortCtrl.text = widget.settings.mixedPort.toString();
      _diagTcpCtrl.text = widget.settings.diagTcpTarget;
      _diagHttpCtrl.text = widget.settings.diagHttpUrl;
      _diagIpv6Ctrl.text = widget.settings.diagIpv6Target;
      _diagTimeoutCtrl.text = widget.settings.diagTimeoutMs.toString();
    }
  }

  @override
  void dispose() {
    _statusTimer?.cancel();
    _mixedPortCtrl.dispose();
    _diagTcpCtrl.dispose();
    _diagHttpCtrl.dispose();
    _diagIpv6Ctrl.dispose();
    _diagTimeoutCtrl.dispose();
    super.dispose();
  }

  void _clearStatus() {
    _statusTimer?.cancel();
    _statusTimer = null;
    if (!mounted || _statusMessage == null) return;
    setState(() {
      _statusMessage = null;
      _statusIsError = false;
    });
  }

  void _showStatus(
    String message, {
    bool isError = false,
    Duration? autoDismiss,
  }) {
    _statusTimer?.cancel();
    _statusTimer = null;
    if (!mounted) return;
    setState(() {
      _statusIsError = isError;
      _statusMessage = message;
    });
    _statusTimer = Timer(
      autoDismiss ?? Duration(seconds: isError ? 6 : 3),
      _clearStatus,
    );
  }

  RuntimeSettings _collectSettings() {
    final parsedTimeout =
        int.tryParse(_diagTimeoutCtrl.text.trim()) ?? widget.settings.diagTimeoutMs;
    final parsedMixedPort =
        int.tryParse(_mixedPortCtrl.text.trim()) ?? widget.settings.mixedPort;
    return RuntimeSettings(
      logLevel: _logLevel,
      mtu: _mtu,
      ipv6Mode: _ipv6Mode,
      fakeIpEnabled: _fakeIpEnabled,
      snifferEnabled: _snifferEnabled,
      mixedPort: parsedMixedPort.clamp(1024, 65535),
      allowLan: _allowLan,
      systemProxy: _systemProxy,
      diagTcpTarget: _diagTcpCtrl.text.trim().isEmpty
          ? 'www.baidu.com:443'
          : _diagTcpCtrl.text.trim(),
      diagHttpUrl: _diagHttpCtrl.text.trim().isEmpty
          ? 'http://connect.rom.miui.com/generate_204'
          : _diagHttpCtrl.text.trim(),
      diagIpv6Target: _diagIpv6Ctrl.text.trim().isEmpty
          ? '[2400:3200::1]:53'
          : _diagIpv6Ctrl.text.trim(),
      diagTimeoutMs: parsedTimeout.clamp(500, 15000),
    );
  }

  String _makeLogFilename() {
    final now = DateTime.now();
    String p2(int v) => v.toString().padLeft(2, '0');
    return 'xiaobaoclash-log-'
        '${now.year}${p2(now.month)}${p2(now.day)}-'
        '${p2(now.hour)}${p2(now.minute)}${p2(now.second)}.txt';
  }

  Future<void> _downloadLogs() async {
    if (_exporting) return;
    _clearStatus();
    setState(() => _exporting = true);
    try {
      final bundle = await widget.onBuildFullLogBundle();
      final filename = _makeLogFilename();
      final savedPath = await widget.onExportLogFile(bundle, filename);
      if (!mounted) return;
      _showStatus(
        '日志已保存：$savedPath（可在文件管理 → 下载/XiaobaoClash 直接发送）',
        autoDismiss: const Duration(seconds: 5),
      );
    } catch (e) {
      if (!mounted) return;
      _showStatus('日志导出失败：$e', isError: true);
    } finally {
      if (mounted) setState(() => _exporting = false);
    }
  }

  Future<void> _copyLogs() async {
    if (_exporting) return;
    _clearStatus();
    setState(() => _exporting = true);
    try {
      final bundle = await widget.onBuildFullLogBundle();
      await Clipboard.setData(ClipboardData(text: bundle));
      if (!mounted) return;
      _showStatus(
        '已复制完整诊断日志（${bundle.length} 字符）到剪贴板，可直接粘贴发送。',
        autoDismiss: const Duration(seconds: 3),
      );
    } catch (e) {
      if (!mounted) return;
      _showStatus('复制日志失败：$e', isError: true);
    } finally {
      if (mounted) setState(() => _exporting = false);
    }
  }

  Future<void> _applySettings() async {
    if (_saving) return;
    _clearStatus();
    setState(() => _saving = true);
    try {
      final res = await widget.onApplySettings(_collectSettings());
      if (!mounted) return;
      _showStatus(res.message, isError: !res.ok);
    } catch (e) {
      if (!mounted) return;
      _showStatus('保存设置失败：$e', isError: true);
    } finally {
      if (mounted) setState(() => _saving = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final scheme = theme.colorScheme;
    final previewLines = widget.coreLogs.length > 80
        ? widget.coreLogs.sublist(widget.coreLogs.length - 80)
        : widget.coreLogs;

    return ListView(
      padding: const EdgeInsets.fromLTRB(16, 12, 16, 28),
      children: [
        if (_statusMessage != null) ...[
          Container(
            key: const Key('settings_status_banner'),
            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
            decoration: BoxDecoration(
              color: _statusIsError
                  ? scheme.errorContainer
                  : scheme.primaryContainer,
              borderRadius: BorderRadius.circular(12),
            ),
            child: Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Expanded(
                  child: SelectableText(
                    _statusMessage!,
                    style: theme.textTheme.bodySmall?.copyWith(
                      color: _statusIsError
                          ? scheme.onErrorContainer
                          : scheme.onPrimaryContainer,
                    ),
                  ),
                ),
                const SizedBox(width: 8),
                IconButton(
                  key: const Key('dismiss_settings_status_button'),
                  icon: const Icon(Icons.close_rounded, size: 18),
                  tooltip: '关闭提示',
                  visualDensity: VisualDensity.compact,
                  padding: EdgeInsets.zero,
                  constraints: const BoxConstraints(),
                  onPressed: _clearStatus,
                ),
              ],
            ),
          ),
          const SizedBox(height: 12),
        ],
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
                    const Icon(Icons.bug_report_outlined, size: 20),
                    const SizedBox(width: 8),
                    Expanded(
                      child: Text(
                        '诊断日志导出与实时查看',
                        style: theme.textTheme.titleMedium?.copyWith(
                          fontWeight: FontWeight.w600,
                        ),
                      ),
                    ),
                    IconButton(
                      tooltip: '刷新核心日志',
                      onPressed: widget.onRefreshLogs,
                      icon: const Icon(Icons.refresh_rounded, size: 20),
                    ),
                    IconButton(
                      tooltip: '清空核心日志',
                      onPressed: widget.onClearLogs,
                      icon: const Icon(Icons.delete_outline, size: 20),
                    ),
                  ],
                ),
                const SizedBox(height: 6),
                Text(
                  widget.isDesktop
                      ? '自动打包 :core 内核日志 + 遥测快照 + 实时连接 + DIAG 诊断结果，一键保存到「下载/XiaobaoClash」或复制发送。'
                      : '自动打包 :core 内核日志 + 遥测快照 + 实时连接 + DIAG 诊断结果 + Android 原生 logcat，一键保存到「下载/XiaobaoClash」或复制发送。',
                  style: theme.textTheme.bodySmall?.copyWith(
                    color: scheme.onSurfaceVariant,
                  ),
                ),
                const SizedBox(height: 12),
                Wrap(
                  spacing: 10,
                  runSpacing: 10,
                  children: [
                    FilledButton.icon(
                      key: const Key('export_log_button'),
                      onPressed: _exporting ? null : _downloadLogs,
                      icon: _exporting
                          ? const SizedBox(
                              width: 16,
                              height: 16,
                              child: CircularProgressIndicator(strokeWidth: 2),
                            )
                          : const Icon(Icons.download_rounded, size: 18),
                      label: const Text('下载日志到 Downloads'),
                    ),
                    OutlinedButton.icon(
                      key: const Key('copy_log_button'),
                      onPressed: _exporting ? null : _copyLogs,
                      icon: const Icon(Icons.copy_all_outlined, size: 18),
                      label: const Text('复制全部日志'),
                    ),
                  ],
                ),
                const SizedBox(height: 12),
                Container(
                  width: double.infinity,
                  constraints: const BoxConstraints(maxHeight: 220),
                  padding: const EdgeInsets.all(10),
                  decoration: BoxDecoration(
                    color: scheme.surfaceContainerHighest.withAlpha(140),
                    borderRadius: BorderRadius.circular(10),
                    border: Border.all(color: scheme.outlineVariant),
                  ),
                  child: SingleChildScrollView(
                    child: SelectableText(
                      previewLines.isEmpty
                          ? '暂无 :core 内存日志（启动 VPN 或把下方日志级别调为 debug 后点右上角刷新）。'
                          : previewLines.join('\n'),
                      style: theme.textTheme.bodySmall?.copyWith(
                        fontFamily: 'monospace',
                        fontSize: 11.5,
                        height: 1.35,
                      ),
                    ),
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
                Text(
                  '内核运行参数',
                  style: theme.textTheme.titleMedium?.copyWith(
                    fontWeight: FontWeight.w600,
                  ),
                ),
                const SizedBox(height: 12),
                Text('日志级别', style: theme.textTheme.labelMedium),
                const SizedBox(height: 6),
                SegmentedButton<String>(
                  segments: const [
                    ButtonSegment(value: 'warn', label: Text('Warn')),
                    ButtonSegment(value: 'info', label: Text('Info')),
                    ButtonSegment(value: 'debug', label: Text('Debug')),
                  ],
                  selected: <String>{_logLevel},
                  onSelectionChanged: (v) =>
                      setState(() => _logLevel = v.first),
                ),
                const SizedBox(height: 14),
                Text('直连 IPv6 策略', style: theme.textTheme.labelMedium),
                const SizedBox(height: 6),
                SegmentedButton<String>(
                  segments: const [
                    ButtonSegment(value: 'prefer-v6', label: Text('优先 IPv6')),
                    ButtonSegment(value: 'dual-stack', label: Text('双栈')),
                    ButtonSegment(value: 'ipv4-only', label: Text('仅 IPv4')),
                  ],
                  selected: <String>{_ipv6Mode},
                  onSelectionChanged: (v) =>
                      setState(() => _ipv6Mode = v.first),
                ),
                const SizedBox(height: 14),
                if (widget.isDesktop) ...[
                  TextField(
                    key: const Key('mixed_port_field'),
                    controller: _mixedPortCtrl,
                    keyboardType: TextInputType.number,
                    decoration: const InputDecoration(
                      labelText: 'Mixed 本地代理端口 (HTTP + SOCKS5 · 重启核心生效)',
                      hintText: '7890',
                      border: OutlineInputBorder(),
                      isDense: true,
                    ),
                  ),
                  const SizedBox(height: 6),
                  SwitchListTile(
                    contentPadding: EdgeInsets.zero,
                    title: const Text('允许局域网设备接入 (allow-lan)'),
                    subtitle: const Text('监听 0.0.0.0，供同一 Wi-Fi 下手机/主机共用代理'),
                    value: _allowLan,
                    onChanged: (v) => setState(() => _allowLan = v),
                  ),
                  SwitchListTile(
                    contentPadding: EdgeInsets.zero,
                    title: const Text('启动代理时自动接管系统代理'),
                    subtitle: const Text('关闭代理或退出窗口时自动恢复系统原设置'),
                    value: _systemProxy,
                    onChanged: (v) => setState(() => _systemProxy = v),
                  ),
                ] else ...[
                  Text('TUN MTU（重启核心生效）', style: theme.textTheme.labelMedium),
                  const SizedBox(height: 6),
                  SegmentedButton<int>(
                    segments: const [
                      ButtonSegment(value: 1500, label: Text('1500')),
                      ButtonSegment(value: 1420, label: Text('1420')),
                      ButtonSegment(value: 1280, label: Text('1280')),
                    ],
                    selected: <int>{_mtu},
                    onSelectionChanged: (v) => setState(() => _mtu = v.first),
                  ),
                  const SizedBox(height: 8),
                ],
                SwitchListTile(
                  contentPadding: EdgeInsets.zero,
                  title: const Text('Fake-IP DNS 拦截'),
                  subtitle: const Text('关闭后回退至上游直查（排查 DNS 问题用）'),
                  value: _fakeIpEnabled,
                  onChanged: (v) => setState(() => _fakeIpEnabled = v),
                ),
                SwitchListTile(
                  contentPadding: EdgeInsets.zero,
                  title: const Text('首包 TLS/HTTP 域名嗅探'),
                  subtitle: const Text('识别无 Fake-IP 直连流量的 SNI 与 Host'),
                  value: _snifferEnabled,
                  onChanged: (v) => setState(() => _snifferEnabled = v),
                ),
                const SizedBox(height: 8),
                Wrap(
                  spacing: 10,
                  runSpacing: 10,
                  children: [
                    FilledButton.icon(
                      key: const Key('save_settings_button'),
                      onPressed: _saving ? null : _applySettings,
                      icon: const Icon(Icons.check_rounded, size: 18),
                      label: const Text('保存并应用到核心'),
                    ),
                    OutlinedButton.icon(
                      onPressed: widget.onRestartCore,
                      icon: const Icon(Icons.restart_alt_rounded, size: 18),
                      label: const Text('重启核心 (:core)'),
                    ),
                  ],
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
                Text(
                  '网络体检 (DIAG) 探测目标',
                  style: theme.textTheme.titleMedium?.copyWith(
                    fontWeight: FontWeight.w600,
                  ),
                ),
                const SizedBox(height: 10),
                TextField(
                  controller: _diagTcpCtrl,
                  decoration: const InputDecoration(
                    labelText: 'Direct TCP 目标 (IP:Port)',
                    border: OutlineInputBorder(),
                    isDense: true,
                  ),
                ),
                const SizedBox(height: 10),
                TextField(
                  controller: _diagHttpCtrl,
                  decoration: const InputDecoration(
                    labelText: 'Direct HTTP URL',
                    border: OutlineInputBorder(),
                    isDense: true,
                  ),
                ),
                const SizedBox(height: 10),
                TextField(
                  controller: _diagIpv6Ctrl,
                  decoration: const InputDecoration(
                    labelText: 'IPv6 TCP 目标 ([IPv6]:Port)',
                    border: OutlineInputBorder(),
                    isDense: true,
                  ),
                ),
                const SizedBox(height: 10),
                TextField(
                  controller: _diagTimeoutCtrl,
                  keyboardType: TextInputType.number,
                  decoration: const InputDecoration(
                    labelText: '单项超时 (ms, 500–15000)',
                    border: OutlineInputBorder(),
                    isDense: true,
                  ),
                ),
                const SizedBox(height: 12),
                FilledButton.tonalIcon(
                  onPressed: _saving ? null : _applySettings,
                  icon: const Icon(Icons.save_outlined, size: 18),
                  label: const Text('保存体检目标'),
                ),
              ],
            ),
          ),
        ),
        if (widget.onOpenSyncPage != null) ...[
          const SizedBox(height: 12),
          Card(
            elevation: 0,
            color: scheme.surfaceContainerLow,
            shape: RoundedRectangleBorder(
              borderRadius: BorderRadius.circular(16),
              side: BorderSide(color: scheme.outlineVariant),
            ),
            clipBehavior: Clip.antiAlias,
            child: ListTile(
              key: const Key('open_sync_settings_tile'),
              leading: const Icon(Icons.cloud_sync_outlined),
              title: const Text('多设备云同步（可选）'),
              subtitle: const Text('WebDAV / HTTPS / GitHub Gist · 单设备无需配置'),
              trailing: const Icon(Icons.chevron_right_rounded),
              onTap: widget.onOpenSyncPage,
            ),
          ),
        ],
      ],
    );
  }
}
