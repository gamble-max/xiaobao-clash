import 'dart:async';

import 'package:flutter/material.dart';

import '../sync/cloud_sync.dart';

enum SyncBackendKind { webdav, https, githubGist }

/// Pluggable Cloud Sync management view supporting WebDAV, generic HTTPS,
/// and GitHub Gist backends via pure `dart:io` `HttpClient`.
class SyncPage extends StatefulWidget {
  const SyncPage({
    super.key,
    required this.buildCurrentBundle,
    required this.onApplyPulledBundle,
  });

  final SyncBundle Function() buildCurrentBundle;
  final Future<void> Function(SyncBundle bundle) onApplyPulledBundle;

  @override
  State<SyncPage> createState() => _SyncPageState();
}

class _SyncPageState extends State<SyncPage> {
  SyncBackendKind _backend = SyncBackendKind.webdav;
  bool _busy = false;
  Timer? _statusTimer;
  String? _statusMessage;
  bool _statusIsError = false;

  // WebDAV fields
  final TextEditingController _webdavUrl = TextEditingController();
  final TextEditingController _webdavUser = TextEditingController();
  final TextEditingController _webdavPass = TextEditingController();

  // Generic HTTPS fields
  final TextEditingController _httpsUrl = TextEditingController();
  final TextEditingController _httpsHeader =
      TextEditingController(text: 'Authorization');
  final TextEditingController _httpsScheme =
      TextEditingController(text: 'Bearer');
  final TextEditingController _httpsToken = TextEditingController();

  // GitHub Gist fields
  final TextEditingController _gistId = TextEditingController();
  final TextEditingController _gistFile =
      TextEditingController(text: 'xiaobao_clash_sync.json');
  final TextEditingController _gistPat = TextEditingController();

  @override
  void dispose() {
    _statusTimer?.cancel();
    _webdavUrl.dispose();
    _webdavUser.dispose();
    _webdavPass.dispose();
    _httpsUrl.dispose();
    _httpsHeader.dispose();
    _httpsScheme.dispose();
    _httpsToken.dispose();
    _gistId.dispose();
    _gistFile.dispose();
    _gistPat.dispose();
    super.dispose();
  }

  CloudSyncProvider _createProvider() {
    switch (_backend) {
      case SyncBackendKind.webdav:
        return WebDavSyncProvider(
          endpointUrl: _webdavUrl.text.trim(),
          username: _webdavUser.text.trim(),
          password: _webdavPass.text,
        );
      case SyncBackendKind.https:
        return HttpsSyncProvider(
          endpointUrl: _httpsUrl.text.trim(),
          token: _httpsToken.text.trim(),
          authHeaderName: _httpsHeader.text.trim(),
          authScheme: _httpsScheme.text.trim(),
        );
      case SyncBackendKind.githubGist:
        return GitHubGistSyncProvider(
          gistId: _gistId.text.trim(),
          personalAccessToken: _gistPat.text.trim(),
          fileName: _gistFile.text.trim(),
        );
    }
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

  void _setStatus(
    String message, {
    bool isError = false,
    bool autoDismiss = true,
  }) {
    _statusTimer?.cancel();
    _statusTimer = null;
    if (!mounted) return;
    setState(() {
      _statusMessage = message;
      _statusIsError = isError;
    });
    if (autoDismiss) {
      _statusTimer = Timer(
        Duration(seconds: isError ? 6 : 3),
        _clearStatus,
      );
    }
  }

  Future<void> _testConnection() async {
    setState(() => _busy = true);
    _setStatus('正在测试云同步连接...', autoDismiss: false);
    try {
      final provider = _createProvider();
      final ok = await provider.testConnection();
      if (!mounted) return;
      _setStatus(
        ok ? '${provider.displayName} 连接测试通过' : '${provider.displayName} 连接未通过',
        isError: !ok,
      );
    } catch (e) {
      if (!mounted) return;
      _setStatus('连接测试失败: $e', isError: true);
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _push() async {
    setState(() => _busy = true);
    _setStatus('正在推送同步包...', autoDismiss: false);
    try {
      final provider = _createProvider();
      final bundle = widget.buildCurrentBundle();
      await provider.push(bundle);
      if (!mounted) return;
      _setStatus('已推送至 ${provider.displayName}: ${bundle.redactedSummary()}');
    } catch (e) {
      if (!mounted) return;
      _setStatus('推送失败: $e', isError: true);
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _pull() async {
    setState(() => _busy = true);
    _setStatus('正在从云端拉取同步包...', autoDismiss: false);
    try {
      final provider = _createProvider();
      final pulled = await provider.pull();
      await widget.onApplyPulledBundle(pulled);
      if (!mounted) return;
      _setStatus('已从 ${provider.displayName} 拉取并应用: ${pulled.redactedSummary()}');
    } catch (e) {
      if (!mounted) return;
      _setStatus('拉取失败: $e', isError: true);
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final scheme = theme.colorScheme;
    final bundle = widget.buildCurrentBundle();

    return ListView(
      padding: const EdgeInsets.fromLTRB(16, 12, 16, 24),
      children: [
        Card(
          elevation: 0,
          color: scheme.primaryContainer.withAlpha(80),
          shape: RoundedRectangleBorder(
            borderRadius: BorderRadius.circular(16),
            side: BorderSide(color: scheme.primary.withAlpha(90)),
          ),
          child: Padding(
            padding: const EdgeInsets.all(14),
            child: Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Icon(Icons.info_outline_rounded, color: scheme.primary, size: 22),
                const SizedBox(width: 10),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        '什么是「同步」？（可选功能，单设备可忽略）',
                        style: theme.textTheme.titleSmall?.copyWith(
                          fontWeight: FontWeight.w600,
                        ),
                      ),
                      const SizedBox(height: 4),
                      Text(
                        '用于在手机、平板、电脑等多台设备之间同步你的订阅链接、已选节点和自定义规则（通过你自己的 WebDAV、HTTPS 接口或 GitHub Gist）。如果只在当前这一台设备上使用，完全无需配置本页，直接忽略即可。',
                        style: theme.textTheme.bodySmall?.copyWith(
                          color: scheme.onSurfaceVariant,
                          height: 1.4,
                        ),
                      ),
                    ],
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
                  '云同步后端（纯原生 dart:io）',
                  style: theme.textTheme.titleMedium?.copyWith(
                    fontWeight: FontWeight.w600,
                  ),
                ),
                const SizedBox(height: 12),
                SizedBox(
                  width: double.infinity,
                  child: SegmentedButton<SyncBackendKind>(
                    segments: const <ButtonSegment<SyncBackendKind>>[
                      ButtonSegment<SyncBackendKind>(
                        value: SyncBackendKind.webdav,
                        label: Text('WebDAV'),
                      ),
                      ButtonSegment<SyncBackendKind>(
                        value: SyncBackendKind.https,
                        label: Text('HTTPS'),
                      ),
                      ButtonSegment<SyncBackendKind>(
                        value: SyncBackendKind.githubGist,
                        label: Text('Gist'),
                      ),
                    ],
                    selected: <SyncBackendKind>{_backend},
                    onSelectionChanged: _busy
                        ? null
                        : (selection) {
                            _clearStatus();
                            setState(() => _backend = selection.first);
                          },
                  ),
                ),
                const SizedBox(height: 16),
                ..._buildBackendFields(),
                const SizedBox(height: 16),
                Wrap(
                  spacing: 10,
                  runSpacing: 8,
                  children: [
                    OutlinedButton.icon(
                      onPressed: _busy ? null : _testConnection,
                      icon: const Icon(Icons.wifi_tethering_outlined, size: 18),
                      label: const Text('测试连接'),
                    ),
                    FilledButton.icon(
                      onPressed: _busy ? null : _push,
                      icon: const Icon(Icons.cloud_upload_outlined, size: 18),
                      label: const Text('推送 (Push)'),
                    ),
                    FilledButton.tonalIcon(
                      onPressed: _busy ? null : _pull,
                      icon: const Icon(Icons.cloud_download_outlined, size: 18),
                      label: const Text('拉取 (Pull)'),
                    ),
                  ],
                ),
              ],
            ),
          ),
        ),
        if (_statusMessage != null) ...[
          const SizedBox(height: 12),
          Container(
            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
            decoration: BoxDecoration(
              color: _statusIsError
                  ? scheme.errorContainer.withAlpha(150)
                  : scheme.secondaryContainer.withAlpha(150),
              borderRadius: BorderRadius.circular(12),
            ),
            child: Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Expanded(
                  child: Text(
                    _statusMessage!,
                    style: theme.textTheme.bodySmall?.copyWith(
                      color: _statusIsError
                          ? scheme.onErrorContainer
                          : scheme.onSecondaryContainer,
                    ),
                  ),
                ),
                const SizedBox(width: 8),
                IconButton(
                  key: const Key('dismiss_sync_status_button'),
                  icon: const Icon(Icons.close_rounded, size: 16),
                  tooltip: '关闭提示',
                  visualDensity: VisualDensity.compact,
                  padding: EdgeInsets.zero,
                  constraints: const BoxConstraints(),
                  onPressed: _clearStatus,
                ),
              ],
            ),
          ),
        ],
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
                  '当前同步包摘要（已脱敏）',
                  style: theme.textTheme.titleSmall?.copyWith(
                    fontWeight: FontWeight.w600,
                  ),
                ),
                const SizedBox(height: 6),
                Text(
                  bundle.redactedSummary(),
                  style: theme.textTheme.bodySmall?.copyWith(
                    color: scheme.onSurfaceVariant,
                  ),
                ),
                const SizedBox(height: 4),
                Text(
                  '同步内容包含：订阅链接清单、手动场景节点选择、用户自定义规则覆盖；所有凭证与 Token 均不写入界面日志。',
                  style: theme.textTheme.labelSmall?.copyWith(
                    color: scheme.onSurfaceVariant,
                  ),
                ),
              ],
            ),
          ),
        ),
      ],
    );
  }

  List<Widget> _buildBackendFields() {
    switch (_backend) {
      case SyncBackendKind.webdav:
        return [
          TextField(
            controller: _webdavUrl,
            enabled: !_busy,
            keyboardType: TextInputType.url,
            decoration: const InputDecoration(
              labelText: 'WebDAV 文件 URL',
              hintText: 'https://dav.example.com/clash/sync.json',
              border: OutlineInputBorder(),
              isDense: true,
            ),
          ),
          const SizedBox(height: 10),
          TextField(
            controller: _webdavUser,
            enabled: !_busy,
            decoration: const InputDecoration(
              labelText: '用户名',
              border: OutlineInputBorder(),
              isDense: true,
            ),
          ),
          const SizedBox(height: 10),
          TextField(
            controller: _webdavPass,
            enabled: !_busy,
            obscureText: true,
            decoration: const InputDecoration(
              labelText: '密码 / 应用专用密码',
              border: OutlineInputBorder(),
              isDense: true,
            ),
          ),
        ];
      case SyncBackendKind.https:
        return [
          TextField(
            controller: _httpsUrl,
            enabled: !_busy,
            keyboardType: TextInputType.url,
            decoration: const InputDecoration(
              labelText: 'HTTPS 同步端点 URL',
              hintText: 'https://sync.example.com/v1/bundle',
              border: OutlineInputBorder(),
              isDense: true,
            ),
          ),
          const SizedBox(height: 10),
          Row(
            children: [
              Expanded(
                child: TextField(
                  controller: _httpsHeader,
                  enabled: !_busy,
                  decoration: const InputDecoration(
                    labelText: '鉴权请求头',
                    border: OutlineInputBorder(),
                    isDense: true,
                  ),
                ),
              ),
              const SizedBox(width: 10),
              Expanded(
                child: TextField(
                  controller: _httpsScheme,
                  enabled: !_busy,
                  decoration: const InputDecoration(
                    labelText: '前缀 (如 Bearer)',
                    border: OutlineInputBorder(),
                    isDense: true,
                  ),
                ),
              ),
            ],
          ),
          const SizedBox(height: 10),
          TextField(
            controller: _httpsToken,
            enabled: !_busy,
            obscureText: true,
            decoration: const InputDecoration(
              labelText: 'Token / Secret',
              border: OutlineInputBorder(),
              isDense: true,
            ),
          ),
        ];
      case SyncBackendKind.githubGist:
        return [
          TextField(
            controller: _gistId,
            enabled: !_busy,
            decoration: const InputDecoration(
              labelText: 'GitHub Gist ID',
              hintText: '例如 a1b2c3d4e5f6...',
              border: OutlineInputBorder(),
              isDense: true,
            ),
          ),
          const SizedBox(height: 10),
          TextField(
            controller: _gistFile,
            enabled: !_busy,
            decoration: const InputDecoration(
              labelText: 'Gist 文件名',
              border: OutlineInputBorder(),
              isDense: true,
            ),
          ),
          const SizedBox(height: 10),
          TextField(
            controller: _gistPat,
            enabled: !_busy,
            obscureText: true,
            decoration: const InputDecoration(
              labelText: 'Personal Access Token (需 gist 权限)',
              border: OutlineInputBorder(),
              isDense: true,
            ),
          ),
        ];
    }
  }
}
