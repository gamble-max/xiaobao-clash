import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:xiaobao_clash/core/ipc_client.dart';
import 'package:xiaobao_clash/main.dart';
import 'package:xiaobao_clash/ui/home_page.dart';
import 'package:xiaobao_clash/ui/settings_page.dart';

class _FakeVpnBridge extends PlatformVpnBridge {
  const _FakeVpnBridge();

  @override
  Future<bool> startVpn() async => true;

  @override
  Future<bool> stopVpn() async => true;

  @override
  Future<String?> getIpcSocketPath() async => null;

  @override
  Future<String?> getActiveConfigPath() async => '/tmp/test_active_config.yaml';

  @override
  Future<String> saveConfigYaml(String yaml) async => '/tmp/test_active_config.yaml';

  @override
  Future<String?> loadConfigYaml() async => null;

  @override
  Future<void> saveProfilesJson(String jsonStr) async {}

  @override
  Future<String?> loadProfilesJson() async => null;

  @override
  Future<bool> restartVpn() async => true;

  @override
  Future<void> saveSettingsJson(String jsonStr) async {}

  @override
  Future<String?> loadSettingsJson() async => null;

  @override
  Future<String> collectAndroidLogcat() async => 'mock logcat line';

  @override
  Future<String> exportDiagnosticLog(String content, String filename) async =>
      'Downloads/XiaobaoClash/$filename';
}

void main() {
  test('filterProxyGroups hides hidden: true groups unless enabled', () {
    const groups = <ProxyGroupSummary>[
      ProxyGroupSummary(
        name: 'SceneMain',
        groupType: 'select',
        hidden: false,
        selected: 'AutoHidden',
        proxies: <String>['AutoHidden', 'DIRECT-V6'],
      ),
      ProxyGroupSummary(
        name: 'AutoHidden',
        groupType: 'url-test',
        hidden: true,
        selected: 'HK-VLESS',
        proxies: <String>['HK-VLESS', 'US-HY2'],
      ),
    ];

    final visibleOnly = filterProxyGroups(groups, showHidden: false);
    expect(visibleOnly.map((g) => g.name), <String>['SceneMain']);

    final allGroups = filterProxyGroups(groups, showHidden: true);
    expect(allGroups.map((g) => g.name), <String>['SceneMain', 'AutoHidden']);
  });

  testWidgets('renders XiaobaoClash minimalist shell and 4 navigation views',
      (tester) async {
    await tester.pumpWidget(
      const XiaobaoClashApp(
        vpnBridge: _FakeVpnBridge(),
        enablePolling: false,
      ),
    );
    await tester.pumpAndSettle();

    expect(find.text('XiaobaoClash'), findsOneWidget);
    expect(find.text('启动 VPN'), findsOneWidget);
    expect(find.byKey(const Key('vpn_toggle_button')), findsOneWidget);
    expect(find.text('场景'), findsOneWidget);
    expect(find.text('配置'), findsOneWidget);
    expect(find.text('连接'), findsOneWidget);
    expect(find.text('同步'), findsNothing);
    expect(find.text('设置'), findsOneWidget);

    await tester.tap(find.text('配置'));
    await tester.pumpAndSettle();
    expect(find.text('已保存配置 (0)'), findsOneWidget);
    expect(find.byKey(const Key('save_profile_button')), findsOneWidget);
    expect(find.byKey(const Key('yaml_editor_field')), findsNothing);
    await tester.ensureVisible(find.byKey(const Key('toggle_yaml_editor')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('toggle_yaml_editor')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('yaml_editor_field')), findsOneWidget);

    await tester.tap(find.text('连接'));
    await tester.pumpAndSettle();
    expect(find.text('SmartSelector 被动遥测'), findsOneWidget);

    await tester.tap(find.text('设置'));
    await tester.pumpAndSettle();
    expect(find.text('诊断日志导出与实时查看'), findsOneWidget);
    expect(find.byKey(const Key('export_log_button')), findsOneWidget);

    tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
      SystemChannels.platform,
      (call) async => null,
    );
    addTearDown(
      () => tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
        SystemChannels.platform,
        null,
      ),
    );

    await tester.tap(find.byKey(const Key('copy_log_button')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('settings_status_banner')), findsOneWidget);
    await tester.pump(const Duration(seconds: 4));
    expect(find.byKey(const Key('settings_status_banner')), findsNothing);

    await tester.scrollUntilVisible(
      find.byKey(const Key('open_sync_settings_tile')),
      300,
      scrollable: find
          .descendant(
            of: find.byType(SettingsPage),
            matching: find.byType(Scrollable),
          )
          .first,
    );
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('open_sync_settings_tile')));
    await tester.pumpAndSettle();
    expect(find.text('多设备云同步'), findsOneWidget);
    expect(find.text('什么是「同步」？（可选功能，单设备可忽略）'), findsOneWidget);
    expect(find.text('云同步后端（纯原生 dart:io）'), findsOneWidget);
    Navigator.of(
      tester.element(find.text('云同步后端（纯原生 dart:io）')),
    ).pop();
    await tester.pumpAndSettle();
  });

  testWidgets(
      'hides hidden: true groups by default, reveals on toggle, and sends SELECT + DIAG',
      (tester) async {
    tester.view.physicalSize = const Size(1080, 1920);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.reset);

    final sentCommands = <String>[];
    final ipc = CoreIpcClient(
      transport: (cmd) async {
        sentCommands.add(cmd);
        if (cmd == 'STATUS') {
          return jsonEncode(<String, dynamic>{
            'version': '0.1.0',
            'state': 'running',
            'tun_fd': 17,
            'mtu': 1500,
            'rx_packets': 88,
            'tx_packets': 66,
            'active_tcp_flows': 3,
            'active_udp_nat': 1,
            'tls_provider': 'rustls-native',
            'network_kind': 'Wifi',
            'mobility_state': 'Stable',
            'loaded_proxies': 3,
            'loaded_rules': 12,
            'visible_groups': <Map<String, dynamic>>[
              <String, dynamic>{
                'name': 'SceneMain',
                'group_type': 'select',
                'hidden': false,
                'selected': 'AutoHidden',
                'proxies': <String>['AutoHidden', 'DIRECT-V6'],
              },
            ],
          });
        }
        if (cmd == 'GROUPS') {
          return jsonEncode(<String, dynamic>{
            'groups': <Map<String, dynamic>>[
              <String, dynamic>{
                'name': 'SceneMain',
                'group_type': 'select',
                'hidden': false,
                'selected': 'AutoHidden',
                'proxies': <String>['AutoHidden', 'DIRECT-V6'],
              },
              <String, dynamic>{
                'name': 'AutoHidden',
                'group_type': 'url-test',
                'hidden': true,
                'selected': 'HK-VLESS',
                'proxies': <String>['HK-VLESS', 'US-HY2'],
              },
            ],
          });
        }
        if (cmd.startsWith('SELECT ')) {
          return '{"ok":true}';
        }
        if (cmd == 'TEST_ALL') {
          return jsonEncode(<String, dynamic>{
            'ok': true,
            'results': <String, dynamic>{
              'HK-VLESS': 185,
              'US-HY2': null,
              'DIRECT-V6': 22,
              'AutoHidden': 185,
            },
          });
        }
        if (cmd == 'DIAG') {
          return jsonEncode(<String, dynamic>{
            'direct_ok': true,
            'direct_latency_ms': 24,
            'ipv6_ok': true,
            'ipv6_latency_ms': 31,
            'fake_ip_ok': true,
            'fake_ip_sample': '198.18.0.5',
            'summary': '核心链路体检通过',
          });
        }
        return '{"ok":true}';
      },
    );

    await tester.pumpWidget(
      XiaobaoClashApp(
        ipcClient: ipc,
        vpnBridge: const _FakeVpnBridge(),
        enablePolling: false,
      ),
    );
    await tester.pump(const Duration(milliseconds: 50));
    await tester.pumpAndSettle();

    // Visible group is rendered, hidden group's nodes are hidden by default.
    expect(find.text('SceneMain'), findsOneWidget);
    expect(find.text('HK-VLESS'), findsNothing);
    expect(find.text('US-HY2'), findsNothing);

    // Toggle "显示底层自动组" on.
    await tester.ensureVisible(find.byKey(const Key('toggle_hidden_groups')));
    await tester.tap(find.byKey(const Key('toggle_hidden_groups')));
    await tester.pumpAndSettle();

    expect(find.text('HK-VLESS'), findsWidgets);
    expect(find.text('US-HY2'), findsOneWidget);

    // Scroll into view and tap US-HY2 chip, verifying SELECT command over UDS.
    await tester.ensureVisible(find.text('US-HY2'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('US-HY2'));
    await tester.pumpAndSettle();

    expect(
      sentCommands,
      contains('SELECT {"group":"AutoHidden","node":"US-HY2"}'),
    );

    // Scroll back up to trigger one-click Network Health Check (DIAG) bottom sheet.
    await tester.ensureVisible(find.byKey(const Key('run_diag_button')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('run_diag_button')));
    await tester.pumpAndSettle();

    expect(find.text('内置网络体检 (DIAG)'), findsOneWidget);
    expect(find.text('核心链路体检通过'), findsOneWidget);
    expect(find.text('24 ms'), findsOneWidget);
    expect(find.text('198.18.0.5'), findsOneWidget);

    // Dismiss DIAG sheet and trigger TEST_ALL to render per-node latency badges on Scene chips.
    Navigator.of(tester.element(find.text('内置网络体检 (DIAG)'))).pop();
    await tester.pumpAndSettle();

    await tester.ensureVisible(find.byKey(const Key('test_all_nodes_button')));
    await tester.tap(find.byKey(const Key('test_all_nodes_button')));
    await tester.pumpAndSettle();

    expect(sentCommands, contains('TEST_ALL'));
    expect(find.text('185ms'), findsWidgets);
    expect(find.text('超时'), findsOneWidget);
  });

  test('SavedProfileStore round-trips multi-profile JSON cleanly', () {
    const store = SavedProfileStore(
      activeId: 'p2',
      profiles: <SavedProfile>[
        SavedProfile(
          id: 'p1',
          name: '主力订阅',
          url: 'https://example.com/sub.yaml',
          yaml: 'mode: rule\n',
          updatedAt: '2026-12-01T08:00:00Z',
          proxyCount: 18,
          ruleCount: 820,
        ),
        SavedProfile(
          id: 'p2',
          name: '备用本地配置',
          yaml: 'mode: direct\n',
          updatedAt: '2026-12-01T08:30:00Z',
        ),
      ],
    );
    final encoded = jsonEncode(store.toJson());
    final decoded =
        SavedProfileStore.fromJson(jsonDecode(encoded) as Map<String, dynamic>);
    expect(decoded.activeId, 'p2');
    expect(decoded.profiles.length, 2);
    expect(decoded.profiles.first.name, '主力订阅');
    expect(decoded.profiles.first.url, 'https://example.com/sub.yaml');
    expect(decoded.profiles.last.url, isNull);
  });
}
