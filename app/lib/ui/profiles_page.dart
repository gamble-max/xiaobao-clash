import 'dart:async';

import 'package:flutter/material.dart';

import '../core/ipc_client.dart';
import '../sync/cloud_sync.dart';

const String _sampleClashYaml = '''mode: rule
ipv6: true
mixed-port: 7890
dns:
  enable: true
  ipv6: true
  fake-ip-range: 198.18.0.1/16
  fake-ip-filter:
    - "+.lan"
    - "+.local"
proxies:
  - name: "DIRECT-V6"
    type: direct
    ip-version: ipv6-prefer
    udp: true
proxy-groups:
  - name: "默认场景"
    type: select
    proxies: ["DIRECT-V6", "REJECT"]
rules:
  - IP-CIDR,192.168.0.0/16,DIRECT-V6,no-resolve
  - MATCH,默认场景
''';

/// Multi-profile manager & Clash/Mihomo subscription importer with `:core` hot reload.
class ProfilesPage extends StatefulWidget {
  const ProfilesPage({
    super.key,
    required this.initialYaml,
    required this.activeConfigPath,
    required this.loadedProxies,
    required this.loadedRules,
    required this.subscriptionUrls,
    required this.onSaveAndReload,
    this.profiles = const <SavedProfile>[],
    this.activeProfileId,
    this.onActivateProfile,
    this.onUpsertProfile,
    this.onDeleteProfile,
    this.onFetchSubscription = fetchSubscriptionYaml,
  });

  final String initialYaml;
  final String? activeConfigPath;
  final int loadedProxies;
  final int loadedRules;
  final List<String> subscriptionUrls;
  final List<SavedProfile> profiles;
  final String? activeProfileId;
  final Future<IpcCommandResult> Function(String yaml, {String? sourceUrl})
      onSaveAndReload;
  final Future<IpcCommandResult> Function(SavedProfile profile)?
      onActivateProfile;
  final Future<IpcCommandResult> Function(
    SavedProfile profile, {
    bool activate,
  })? onUpsertProfile;
  final Future<void> Function(String profileId)? onDeleteProfile;
  final Future<String> Function(String url) onFetchSubscription;

  @override
  State<ProfilesPage> createState() => _ProfilesPageState();
}

class _ProfilesPageState extends State<ProfilesPage> {
  late final TextEditingController _nameController;
  late final TextEditingController _urlController;
  late final TextEditingController _yamlController;
  String? _editingProfileId;
  bool _busy = false;
  bool _showYamlEditor = false;
  Timer? _statusTimer;
  String? _statusMessage;
  bool _statusIsError = false;

  @override
  void initState() {
    super.initState();
    final active = _findActiveProfile();
    _editingProfileId = active?.id;
    _nameController = TextEditingController(
      text: active?.name ?? '默认配置',
    );
    _urlController = TextEditingController(
      text: active?.url ??
          (widget.subscriptionUrls.isNotEmpty
              ? widget.subscriptionUrls.first
              : ''),
    );
    _yamlController = TextEditingController(
      text: active?.yaml ?? widget.initialYaml,
    );
  }

  SavedProfile? _findActiveProfile() {
    if (widget.profiles.isEmpty) return null;
    if (widget.activeProfileId != null) {
      for (final p in widget.profiles) {
        if (p.id == widget.activeProfileId) return p;
      }
    }
    return widget.profiles.first;
  }

  @override
  void didUpdateWidget(covariant ProfilesPage oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.initialYaml.isEmpty &&
        widget.initialYaml.isNotEmpty &&
        _yamlController.text.isEmpty) {
      _yamlController.text = widget.initialYaml;
    }
    if (oldWidget.profiles.isEmpty && widget.profiles.isNotEmpty) {
      final active = _findActiveProfile();
      if (active != null && _editingProfileId == null) {
        _editingProfileId = active.id;
        _nameController.text = active.name;
        if (active.url != null && active.url!.isNotEmpty) {
          _urlController.text = active.url!;
        }
        if (active.yaml.isNotEmpty && _yamlController.text.isEmpty) {
          _yamlController.text = active.yaml;
        }
      }
    }
    if (oldWidget.subscriptionUrls.isEmpty &&
        widget.subscriptionUrls.isNotEmpty &&
        _urlController.text.isEmpty) {
      _urlController.text = widget.subscriptionUrls.first;
    }
  }

  @override
  void dispose() {
    _statusTimer?.cancel();
    _nameController.dispose();
    _urlController.dispose();
    _yamlController.dispose();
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

  String _inferNameFromUrl(String url) {
    final uri = Uri.tryParse(url);
    if (uri != null && uri.host.isNotEmpty) {
      return uri.host;
    }
    return '订阅配置 ${widget.profiles.length + 1}';
  }

  String _nowIso() => DateTime.now().toUtc().toIso8601String();

  String _formatUpdatedAt(String iso) {
    final dt = DateTime.tryParse(iso)?.toLocal();
    if (dt == null) return '';
    String p2(int v) => v.toString().padLeft(2, '0');
    return '${dt.month}-${p2(dt.day)} ${p2(dt.hour)}:${p2(dt.minute)}';
  }

  void _startNewProfile() {
    setState(() {
      _editingProfileId = null;
      _nameController.text = '配置 ${widget.profiles.length + 1}';
      _urlController.clear();
      _yamlController.clear();
    });
    _setStatus('已切换到新建模式：输入名称 + 订阅链接或 YAML 后保存即可复用');
  }

  void _loadProfileIntoEditor(SavedProfile profile) {
    final isLocalYaml = profile.url == null || profile.url!.trim().isEmpty;
    setState(() {
      _editingProfileId = profile.id;
      _nameController.text = profile.name;
      _urlController.text = profile.url ?? '';
      _yamlController.text = profile.yaml;
      _showYamlEditor = isLocalYaml;
    });
    _setStatus('已载入「${profile.name}」到配置栏');
  }

  Future<void> _activateSavedProfile(SavedProfile profile) async {
    if (_busy) return;
    setState(() => _busy = true);
    _setStatus('正在切换并重载「${profile.name}」...', autoDismiss: false);
    try {
      final res = widget.onActivateProfile != null
          ? await widget.onActivateProfile!(profile)
          : await widget.onSaveAndReload(profile.yaml, sourceUrl: profile.url);
      if (!mounted) return;
      _editingProfileId = profile.id;
      _nameController.text = profile.name;
      _urlController.text = profile.url ?? '';
      _yamlController.text = profile.yaml;
      _setStatus(
        '已启用「${profile.name}」· ${res.message}',
        isError: !res.ok && res.message.contains('失败'),
      );
    } catch (e) {
      if (!mounted) return;
      _setStatus('切换配置失败: $e', isError: true);
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _refreshSavedProfile(SavedProfile profile) async {
    final url = profile.url?.trim() ?? '';
    if (url.isEmpty || _busy) return;
    setState(() => _busy = true);
    _setStatus(
      '正在更新「${profile.name}」(${redactSecretUrl(url)})...',
      autoDismiss: false,
    );
    try {
      final yaml = await widget.onFetchSubscription(url);
      if (!mounted) return;
      final updated = profile.copyWith(yaml: yaml, updatedAt: _nowIso());
      final isActive = profile.id == widget.activeProfileId;
      final res = widget.onUpsertProfile != null
          ? await widget.onUpsertProfile!(updated, activate: isActive)
          : await widget.onSaveAndReload(yaml, sourceUrl: url);
      if (!mounted) return;
      if (_editingProfileId == profile.id) {
        _yamlController.text = yaml;
      }
      _setStatus(
        '已更新「${profile.name}」(${yaml.length} 字节)${isActive ? ' · ${res.message}' : ''}',
      );
    } catch (e) {
      if (!mounted) return;
      _setStatus('更新「${profile.name}」失败: $e', isError: true);
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _deleteSavedProfile(SavedProfile profile) async {
    if (_busy || widget.onDeleteProfile == null) return;
    setState(() => _busy = true);
    try {
      await widget.onDeleteProfile!(profile.id);
      if (!mounted) return;
      if (_editingProfileId == profile.id) {
        _editingProfileId = null;
      }
      _setStatus('已删除配置「${profile.name}」');
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _fetchFromUrl() async {
    final url = _urlController.text.trim();
    if (url.isEmpty) {
      _setStatus('请先输入 Clash/Mihomo 订阅 URL', isError: true);
      return;
    }
    setState(() => _busy = true);
    _setStatus(
      '正在拉取订阅 (${redactSecretUrl(url)})...',
      autoDismiss: false,
    );
    try {
      final yaml = await widget.onFetchSubscription(url);
      if (!mounted) return;
      _yamlController.text = yaml;
      final rawName = _nameController.text.trim();
      final name = rawName.isEmpty || rawName == '默认配置'
          ? _inferNameFromUrl(url)
          : rawName;
      _nameController.text = name;

      final profile = SavedProfile(
        id: _editingProfileId ??
            DateTime.now().microsecondsSinceEpoch.toString(),
        name: name,
        url: url,
        yaml: yaml,
        updatedAt: _nowIso(),
      );
      _editingProfileId = profile.id;

      final res = widget.onUpsertProfile != null
          ? await widget.onUpsertProfile!(profile, activate: true)
          : await widget.onSaveAndReload(yaml, sourceUrl: url);
      if (!mounted) return;
      _setStatus('已保存并启用「$name」(${yaml.length} 字节) · ${res.message}');
    } catch (e) {
      if (!mounted) return;
      _setStatus('拉取订阅失败: $e', isError: true);
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _saveAndReload({bool asNew = false}) async {
    final yaml = _yamlController.text;
    if (yaml.trim().isEmpty) {
      _setStatus('YAML 内容为空，无法保存', isError: true);
      return;
    }
    final url = _urlController.text.trim();
    final rawName = _nameController.text.trim();
    final name = rawName.isEmpty
        ? (url.isNotEmpty
            ? _inferNameFromUrl(url)
            : '配置 ${widget.profiles.length + 1}')
        : rawName;

    setState(() => _busy = true);
    _setStatus('正在保存「$name」并热重载...', autoDismiss: false);
    try {
      final id = (!asNew && _editingProfileId != null)
          ? _editingProfileId!
          : DateTime.now().microsecondsSinceEpoch.toString();
      final profile = SavedProfile(
        id: id,
        name: name,
        url: url.isEmpty ? null : url,
        yaml: yaml,
        updatedAt: _nowIso(),
      );
      _editingProfileId = profile.id;

      final res = widget.onUpsertProfile != null
          ? await widget.onUpsertProfile!(profile, activate: true)
          : await widget.onSaveAndReload(
              yaml,
              sourceUrl: url.isEmpty ? null : url,
            );
      if (!mounted) return;
      _setStatus(
        '已保存「$name」· ${res.message}',
        isError: !res.ok && res.message.contains('失败'),
      );
    } catch (e) {
      if (!mounted) return;
      _setStatus('保存配置失败: $e', isError: true);
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final scheme = theme.colorScheme;

    return ListView(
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
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Text(
                            '已保存配置 (${widget.profiles.length})',
                            style: theme.textTheme.titleMedium?.copyWith(
                              fontWeight: FontWeight.w600,
                            ),
                          ),
                          Text(
                            '支持多份配置持久保存、一键切换与订阅更新',
                            style: theme.textTheme.bodySmall?.copyWith(
                              color: scheme.onSurfaceVariant,
                            ),
                          ),
                        ],
                      ),
                    ),
                    OutlinedButton.icon(
                      key: const Key('new_profile_button'),
                      onPressed: _busy ? null : _startNewProfile,
                      icon: const Icon(Icons.add_rounded, size: 18),
                      label: const Text('新建配置'),
                    ),
                  ],
                ),
                const SizedBox(height: 12),
                if (widget.profiles.isEmpty)
                  Text(
                    '暂无已保存的配置。在下方输入订阅链接或粘贴 YAML 后点击「保存并启用」，即可沉淀到此处长期复用。',
                    style: theme.textTheme.bodySmall?.copyWith(
                      color: scheme.onSurfaceVariant,
                    ),
                  )
                else
                  ...widget.profiles.map((profile) {
                    final isActive = profile.id == widget.activeProfileId;
                    final updatedText = _formatUpdatedAt(profile.updatedAt);
                    final subtitleParts = <String>[
                      if (profile.url != null && profile.url!.isNotEmpty)
                        redactSecretUrl(profile.url!)
                      else
                        '本地 YAML',
                      if (isActive &&
                          (widget.loadedProxies > 0 || widget.loadedRules > 0))
                        '${widget.loadedProxies} 节点 · ${widget.loadedRules} 规则'
                      else
                        '${(profile.yaml.length / 1024).toStringAsFixed(1)} KB',
                      if (updatedText.isNotEmpty) updatedText,
                    ];

                    return Container(
                      margin: const EdgeInsets.only(bottom: 8),
                      padding: const EdgeInsets.all(12),
                      decoration: BoxDecoration(
                        color: isActive
                            ? scheme.primaryContainer.withAlpha(85)
                            : scheme.surface,
                        borderRadius: BorderRadius.circular(12),
                        border: Border.all(
                          color: isActive
                              ? scheme.primary
                              : scheme.outlineVariant,
                        ),
                      ),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Row(
                            children: [
                              Expanded(
                                child: Text(
                                  profile.name,
                                  overflow: TextOverflow.ellipsis,
                                  style: theme.textTheme.titleSmall?.copyWith(
                                    fontWeight: FontWeight.w600,
                                  ),
                                ),
                              ),
                              if (isActive)
                                Container(
                                  padding: const EdgeInsets.symmetric(
                                    horizontal: 8,
                                    vertical: 2,
                                  ),
                                  decoration: BoxDecoration(
                                    color: scheme.primary,
                                    borderRadius: BorderRadius.circular(99),
                                  ),
                                  child: Text(
                                    '使用中',
                                    style:
                                        theme.textTheme.labelSmall?.copyWith(
                                      color: scheme.onPrimary,
                                      fontWeight: FontWeight.w600,
                                    ),
                                  ),
                                ),
                            ],
                          ),
                          const SizedBox(height: 4),
                          Text(
                            subtitleParts.join(' · '),
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: theme.textTheme.bodySmall?.copyWith(
                              color: scheme.onSurfaceVariant,
                            ),
                          ),
                          const SizedBox(height: 8),
                          Wrap(
                            spacing: 8,
                            runSpacing: 6,
                            children: [
                              if (!isActive)
                                FilledButton.tonalIcon(
                                  onPressed: _busy
                                      ? null
                                      : () => _activateSavedProfile(profile),
                                  icon: const Icon(
                                    Icons.check_circle_outline,
                                    size: 16,
                                  ),
                                  label: const Text('启用'),
                                ),
                              if (profile.url != null &&
                                  profile.url!.isNotEmpty)
                                OutlinedButton.icon(
                                  onPressed: _busy
                                      ? null
                                      : () => _refreshSavedProfile(profile),
                                  icon: const Icon(
                                    Icons.sync_rounded,
                                    size: 16,
                                  ),
                                  label: const Text('更新订阅'),
                                ),
                              OutlinedButton.icon(
                                onPressed: _busy
                                    ? null
                                    : () => _loadProfileIntoEditor(profile),
                                icon: const Icon(
                                  Icons.edit_outlined,
                                  size: 16,
                                ),
                                label: const Text('编辑'),
                              ),
                              if (widget.onDeleteProfile != null)
                                TextButton.icon(
                                  onPressed: _busy
                                      ? null
                                      : () => _deleteSavedProfile(profile),
                                  icon: Icon(
                                    Icons.delete_outline,
                                    size: 16,
                                    color: scheme.error,
                                  ),
                                  label: Text(
                                    '删除',
                                    style: TextStyle(color: scheme.error),
                                  ),
                                ),
                            ],
                          ),
                        ],
                      ),
                    );
                  }),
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
                  key: const Key('dismiss_profiles_status_button'),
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
                  _editingProfileId == null ? '新建配置' : '编辑配置 / 导入订阅',
                  style: theme.textTheme.titleMedium?.copyWith(
                    fontWeight: FontWeight.w600,
                  ),
                ),
                const SizedBox(height: 10),
                TextField(
                  key: const Key('profile_name_field'),
                  controller: _nameController,
                  enabled: !_busy,
                  decoration: const InputDecoration(
                    labelText: '配置名称（方便保存复用）',
                    hintText: '例如：日常配置 / 备用节点',
                    border: OutlineInputBorder(),
                    isDense: true,
                  ),
                ),
                const SizedBox(height: 10),
                TextField(
                  controller: _urlController,
                  enabled: !_busy,
                  keyboardType: TextInputType.url,
                  decoration: const InputDecoration(
                    labelText: '订阅 URL（可选，保存后支持一键更新）',
                    hintText: 'https://example.com/sub/clash.yaml',
                    border: OutlineInputBorder(),
                    isDense: true,
                  ),
                ),
                const SizedBox(height: 12),
                Wrap(
                  spacing: 10,
                  runSpacing: 8,
                  children: [
                    FilledButton.icon(
                      onPressed: _busy ? null : _fetchFromUrl,
                      icon: const Icon(Icons.cloud_download_outlined, size: 18),
                      label: const Text('拉取并保存启用'),
                    ),
                    OutlinedButton.icon(
                      onPressed: _busy
                          ? null
                          : () {
                              _yamlController.text = _sampleClashYaml;
                              if (_nameController.text.trim().isEmpty) {
                                _nameController.text = '直连示例模板';
                              }
                              setState(() => _showYamlEditor = true);
                              _setStatus('已填入最小直连示例模板，点击「保存并启用」生效');
                            },
                      icon: const Icon(Icons.auto_fix_high_outlined, size: 18),
                      label: const Text('填入示例模板'),
                    ),
                  ],
                ),
                const SizedBox(height: 14),
                Material(
                  color: scheme.surface,
                  borderRadius: BorderRadius.circular(12),
                  child: InkWell(
                    key: const Key('toggle_yaml_editor'),
                    borderRadius: BorderRadius.circular(12),
                    onTap: () =>
                        setState(() => _showYamlEditor = !_showYamlEditor),
                    child: Container(
                      padding: const EdgeInsets.symmetric(
                        horizontal: 12,
                        vertical: 10,
                      ),
                      decoration: BoxDecoration(
                        borderRadius: BorderRadius.circular(12),
                        border: Border.all(color: scheme.outlineVariant),
                      ),
                      child: Row(
                        children: [
                          const Icon(Icons.code_rounded, size: 18),
                          const SizedBox(width: 10),
                          Expanded(
                            child: Column(
                              crossAxisAlignment: CrossAxisAlignment.start,
                              children: [
                                Text(
                                  '原始 YAML 配置',
                                  style: theme.textTheme.titleSmall?.copyWith(
                                    fontWeight: FontWeight.w600,
                                  ),
                                ),
                                Text(
                                  _yamlController.text.trim().isEmpty
                                      ? '未填写（点击展开粘贴或编辑）'
                                      : '${(_yamlController.text.length / 1024).toStringAsFixed(1)} KB · ${widget.loadedProxies} 节点 · ${widget.loadedRules} 规则',
                                  style: theme.textTheme.labelSmall?.copyWith(
                                    color: scheme.onSurfaceVariant,
                                  ),
                                ),
                              ],
                            ),
                          ),
                          Text(
                            _showYamlEditor ? '收起' : '查看 / 编辑',
                            style: theme.textTheme.labelMedium?.copyWith(
                              color: scheme.primary,
                              fontWeight: FontWeight.w600,
                            ),
                          ),
                          const SizedBox(width: 4),
                          Icon(
                            _showYamlEditor
                                ? Icons.expand_less_rounded
                                : Icons.expand_more_rounded,
                            size: 20,
                            color: scheme.primary,
                          ),
                        ],
                      ),
                    ),
                  ),
                ),
                if (_showYamlEditor) ...[
                  if (widget.activeConfigPath != null) ...[
                    const SizedBox(height: 8),
                    Text(
                      widget.activeConfigPath!,
                      overflow: TextOverflow.ellipsis,
                      style: theme.textTheme.labelSmall?.copyWith(
                        fontFamily: 'monospace',
                        color: scheme.onSurfaceVariant,
                      ),
                    ),
                  ],
                  const SizedBox(height: 8),
                  TextField(
                    key: const Key('yaml_editor_field'),
                    controller: _yamlController,
                    enabled: !_busy,
                    minLines: 8,
                    maxLines: 16,
                    style: const TextStyle(
                      fontFamily: 'monospace',
                      fontSize: 12.5,
                    ),
                    decoration: const InputDecoration(
                      hintText: '在此粘贴或微调 Clash YAML...',
                      border: OutlineInputBorder(),
                      alignLabelWithHint: true,
                    ),
                  ),
                ],
                const SizedBox(height: 12),
                Wrap(
                  spacing: 10,
                  runSpacing: 8,
                  alignment: WrapAlignment.end,
                  children: [
                    if (_editingProfileId != null)
                      OutlinedButton.icon(
                        onPressed:
                            _busy ? null : () => _saveAndReload(asNew: true),
                        icon: const Icon(Icons.copy_outlined, size: 18),
                        label: const Text('另存为新配置'),
                      ),
                    FilledButton.tonalIcon(
                      key: const Key('save_profile_button'),
                      onPressed: _busy ? null : () => _saveAndReload(),
                      icon: const Icon(Icons.save_outlined, size: 18),
                      label: const Text('保存并启用'),
                    ),
                  ],
                ),
              ],
            ),
          ),
        ),
      ],
    );
  }
}
