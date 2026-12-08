import 'dart:convert';
import 'dart:io';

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

    test('parses Mixed inbound snapshot and desktop RuntimeSettings fields', () {
      final snap = EngineStatusSnapshot.fromJson(<String, dynamic>{
        'version': '0.2.0',
        'state': 'running',
        'mtu': 1500,
        'mixed_port': 7890,
        'inbound_mode': 'mixed',
        'system_proxy_enabled': true,
        'rx_packets': 12,
        'tx_packets': 18,
        'active_tcp_flows': 2,
        'active_udp_nat': 1,
        'tls_provider': 'xiaobao-rustls-ring-v1',
        'network_kind': 'Wifi',
        'mobility_state': 'Stable',
        'loaded_proxies': 5,
        'loaded_rules': 40,
      });
      expect(snap.isRunning, isTrue);
      expect(snap.isMixedMode, isTrue);
      expect(snap.mixedPort, 7890);
      expect(snap.systemProxyEnabled, isTrue);

      final settings = RuntimeSettings.fromJson(<String, dynamic>{
        'log_level': 'debug',
        'mixed_port': 17890,
        'allow_lan': true,
        'system_proxy': false,
      });
      expect(settings.mixedPort, 17890);
      expect(settings.allowLan, isTrue);
      expect(settings.systemProxy, isFalse);
      expect(settings.toJson()['mixed_port'], 17890);
      expect(settings.toJson()['allow_lan'], isTrue);
      expect(settings.toJson()['system_proxy'], isFalse);
    });

    test('loopback TCP IPC authenticates with token and redacts endpoint', () async {
      final receivedLines = <String>[];
      final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      addTearDown(server.close);

      server.listen((socket) {
        utf8.decoder
            .bind(socket)
            .transform(const LineSplitter())
            .listen((line) async {
          receivedLines.add(line);
          if (line == 'AUTH tok999 PING') {
            socket.write('{"ok":true,"pong":"xiaobao-core"}\n');
          } else if (line == 'AUTH tok999 SYSTEM_PROXY {"enabled":true}') {
            socket.write('{"ok":true,"enabled":true}\n');
          } else {
            socket.write('{"ok":false,"error":"unauthorized"}\n');
          }
          await socket.flush();
          await socket.close();
        });
      });

      final client = CoreIpcClient(
        socketPath: 'tcp://127.0.0.1:${server.port}?token=tok999',
      );
      expect(client.redactedSocketPath, 'tcp://127.0.0.1:${server.port}');
      expect(await client.ping(), isTrue);

      final sp = await client.setSystemProxy(true);
      expect(sp.ok, isTrue);
      expect(receivedLines, <String>[
        'AUTH tok999 PING',
        'AUTH tok999 SYSTEM_PROXY {"enabled":true}',
      ]);
    });
  });
}
