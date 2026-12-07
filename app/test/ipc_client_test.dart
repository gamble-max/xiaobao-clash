import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';
import 'package:xiaobao_clash/core/ipc_client.dart';

void main() {
  group('CoreIpcClient JSON parsing & command protocol', () {
    test('parses STATUS EngineStatusSnapshot cleanly', () async {
      final commands = <String>[];
      final client = CoreIpcClient(
        transport: (cmd) async {
          commands.add(cmd);
          return jsonEncode(<String, dynamic>{
            'version': '0.1.0',
            'state': 'running',
            'tun_fd': 42,
            'mtu': 1500,
            'ipc_socket_path': '/data/files/xiaobao_core.sock',
            'rx_packets': 1234,
            'tx_packets': 5678,
            'active_tcp_flows': 9,
            'active_udp_nat': 4,
            'tls_provider': 'rustls-native',
            'network_kind': 'Wifi',
            'mobility_state': 'Stable',
            'loaded_proxies': 18,
            'loaded_rules': 834,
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
        },
      );

      final snap = await client.getStatus();
      expect(commands, <String>['STATUS']);
      expect(snap, isNotNull);
      expect(snap!.version, '0.1.0');
      expect(snap.isRunning, isTrue);
      expect(snap.tunFd, 42);
      expect(snap.mtu, 1500);
      expect(snap.rxPackets, 1234);
      expect(snap.txPackets, 5678);
      expect(snap.activeTcpFlows, 9);
      expect(snap.activeUdpNat, 4);
      expect(snap.tlsProvider, 'rustls-native');
      expect(snap.loadedProxies, 18);
      expect(snap.loadedRules, 834);
      expect(snap.visibleGroups, hasLength(1));
      expect(snap.visibleGroups.first.activeProxy, 'AutoHidden');
    });

    test('parses GROUPS including hidden: true groups', () async {
      final client = CoreIpcClient(
        transport: (cmd) async {
          expect(cmd, 'GROUPS');
          return jsonEncode(<String, dynamic>{
            'groups': <Map<String, dynamic>>[
              <String, dynamic>{
                'name': 'AI',
                'group_type': 'select',
                'hidden': false,
                'selected': 'Auto-US',
                'proxies': <String>['Auto-US', 'US-HY2'],
              },
              <String, dynamic>{
                'name': 'Auto-US',
                'group_type': 'url-test',
                'hidden': true,
                'selected': 'US-VLESS',
                'proxies': <String>['US-VLESS', 'US-HY2'],
              },
            ],
          });
        },
      );

      final groups = await client.getGroups();
      expect(groups, hasLength(2));
      expect(groups[0].hidden, isFalse);
      expect(groups[1].hidden, isTrue);
      expect(groups[1].activeProxy, 'US-VLESS');
    });

    test('formats SELECT, RELOAD, PING, DIAG, and CONNECTIONS commands',
        () async {
      final sent = <String>[];
      final client = CoreIpcClient(
        transport: (cmd) async {
          sent.add(cmd);
          if (cmd == 'PING') {
            return '{"ok":true,"pong":"xiaobao-core"}';
          }
          if (cmd.startsWith('SELECT ')) {
            return '{"ok":true}';
          }
          if (cmd.startsWith('RELOAD ')) {
            return '{"ok":true}';
          }
          if (cmd == 'DIAG') {
            return jsonEncode(<String, dynamic>{
              'direct_ok': true,
              'direct_latency_ms': 28,
              'ipv6_ok': true,
              'ipv6_latency_ms': 35,
              'fake_ip_ok': true,
              'fake_ip_sample': '198.18.0.2',
              'summary': '全链路健康',
            });
          }
          if (cmd == 'CONNECTIONS') {
            return jsonEncode(<String, dynamic>{
              'connections': <Map<String, dynamic>>[
                <String, dynamic>{
                  'id': 7,
                  'network': 'tcp',
                  'domain': 'api.openai.com',
                  'target': '198.18.0.2:443',
                  'rule': 'DOMAIN-SUFFIX,openai.com',
                  'proxy': 'US-VLESS',
                  'rx_bytes': 4096,
                  'tx_bytes': 1024,
                  'active': true,
                },
              ],
              'smart_nodes': <Map<String, dynamic>>[
                <String, dynamic>{
                  'node_name': 'US-VLESS',
                  'ewma_throughput_bps': 45000000.0,
                  'ewma_rtt_ms': 142.5,
                  'rtt_jitter_ms': 8.2,
                  'handshake_ok': 20,
                  'handshake_fail': 0,
                  'consecutive_udp_timeouts': 0,
                },
              ],
            });
          }
          return null;
        },
      );

      expect(await client.ping(), isTrue);

      final sel = await client.selectNode('🚀 节点选择', '🇭🇰 香港 01');
      expect(sel.ok, isTrue);

      final reload =
          await client.reloadConfig('/data/files/active_config.yaml\nINJECT');
      expect(reload.ok, isTrue);

      final diag = await client.runDiagnostics();
      expect(diag, isNotNull);
      expect(diag!.directOk, isTrue);
      expect(diag.directLatencyMs, 28);
      expect(diag.ipv6Ok, isTrue);
      expect(diag.fakeIpSample, '198.18.0.2');

      final conns = await client.getConnections();
      expect(conns, isNotNull);
      expect(conns!.connections.single.displayHost, 'api.openai.com');
      expect(conns.smartNodes.single.throughputMbps, closeTo(45.0, 0.01));

      expect(sent[0], 'PING');
      expect(
        sent[1],
        'SELECT {"group":"🚀 节点选择","node":"🇭🇰 香港 01"}',
      );
      expect(sent[2], 'RELOAD /data/files/active_config.yamlINJECT');
      expect(sent[3], 'DIAG');
      expect(sent[4], 'CONNECTIONS');
    });

    test('gracefully falls back when disconnected or malformed JSON', () async {
      final offlineClient = CoreIpcClient(transport: (_) async => null);
      expect(await offlineClient.ping(), isFalse);
      expect(await offlineClient.getStatus(), isNull);
      expect(await offlineClient.getGroups(), isEmpty);
      expect((await offlineClient.selectNode('G', 'N')).ok, isFalse);
      expect(await offlineClient.runDiagnostics(), isNull);
      expect(await offlineClient.getConnections(), isNull);

      final badJsonClient = CoreIpcClient(transport: (_) async => '{broken');
      expect(await badJsonClient.getStatus(), isNull);
      expect(await badJsonClient.getGroups(), isEmpty);
    });
  });
}
