import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:xiaobao_clash/sync/cloud_sync.dart';

class _PassthroughHttpOverrides extends HttpOverrides {}

void main() {
  group('SyncBundle serialization & secret redaction', () {
    test('roundtrips SyncBundle JSON cleanly', () {
      const original = SyncBundle(
        schemaVersion: 1,
        updatedAt: '2026-11-30T15:00:00Z',
        deviceName: 'Pixel-9',
        subscriptionUrls: <String>[
          'https://sub.example.com/s/abcdef1234567890abcdef/clash.yaml?token=topsecret',
        ],
        selectedNodes: <String, String>{
          'SceneMain': 'HK-VLESS',
          'AI': 'US-HY2',
        },
        userRules: <String>[
          'DOMAIN-SUFFIX,openai.com,AI',
          'IP-CIDR,192.168.0.0/16,DIRECT,no-resolve',
        ],
      );

      final encoded = original.toPrettyJson();
      final decoded = SyncBundle.fromJsonString(encoded);

      expect(decoded.schemaVersion, 1);
      expect(decoded.updatedAt, '2026-11-30T15:00:00Z');
      expect(decoded.deviceName, 'Pixel-9');
      expect(decoded.subscriptionUrls, original.subscriptionUrls);
      expect(decoded.selectedNodes, original.selectedNodes);
      expect(decoded.userRules, original.userRules);

      final summary = decoded.redactedSummary();
      expect(summary, isNot(contains('topsecret')));
      expect(summary, isNot(contains('abcdef1234567890abcdef')));
      expect(summary, contains('sub.example.com'));
    });

    test('redacts secrets in URLs and provider toString()', () {
      expect(
        redactSecretUrl('https://user:pass@sub.example.com/s/0123456789abcdef0123/cfg?key=xyz'),
        'https://sub.example.com/s/***/cfg?***',
      );

      final dav = WebDavSyncProvider(
        endpointUrl: 'https://dav.example.com/sync.json',
        username: 'alice',
        password: 'super-secret-password',
      );
      expect(dav.toString(), isNot(contains('super-secret-password')));

      final gist = GitHubGistSyncProvider(
        gistId: 'gist123',
        personalAccessToken: 'test_pat_secret_123',
      );
      expect(gist.toString(), isNot(contains('test_pat_secret_123')));
    });
  });

  group('CloudSyncProvider request construction & loopback HTTP', () {
    test('builds WebDAV Basic Auth headers and executes PUT/GET/HEAD', () async {
      await HttpOverrides.runWithHttpOverrides(() async {
        String? storedBody;
        String? seenAuth;
        final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
        addTearDown(() => server.close(force: true));

        server.listen((HttpRequest req) async {
          seenAuth = req.headers.value(HttpHeaders.authorizationHeader);
          if (req.method == 'PUT') {
            storedBody = await utf8.decoder.bind(req).join();
            req.response.statusCode = HttpStatus.created;
            await req.response.close();
          } else if (req.method == 'GET') {
            req.response.statusCode = HttpStatus.ok;
            req.response.write(storedBody ?? '{}');
            await req.response.close();
          } else if (req.method == 'HEAD') {
            req.response.statusCode = HttpStatus.ok;
            await req.response.close();
          }
        });

        final provider = WebDavSyncProvider(
          endpointUrl: 'http://127.0.0.1:${server.port}/clash/sync.json',
          username: 'alice',
          password: 'secret',
        );

        final headers = provider.buildHeaders(includeContentType: true);
        expect(
          headers[HttpHeaders.authorizationHeader],
          'Basic ${base64Encode(utf8.encode('alice:secret'))}',
        );

        const bundle = SyncBundle(
          updatedAt: '2026-11-30T15:00:00Z',
          selectedNodes: <String, String>{'SceneMain': 'HK-1'},
          userRules: <String>['MATCH,SceneMain'],
        );

        expect(await provider.testConnection(), isTrue);
        await provider.push(bundle);
        expect(seenAuth, headers[HttpHeaders.authorizationHeader]);

        final pulled = await provider.pull();
        expect(pulled.selectedNodes['SceneMain'], 'HK-1');
        expect(pulled.userRules, <String>['MATCH,SceneMain']);
      }, _PassthroughHttpOverrides());
    });

    test('builds GitHub Gist PATCH payload/headers and executes PATCH/GET',
        () async {
      await HttpOverrides.runWithHttpOverrides(() async {
        String? gistContent;
        String? seenAuth;
        String? seenApiVersion;
        final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
        addTearDown(() => server.close(force: true));

        server.listen((HttpRequest req) async {
          seenAuth = req.headers.value(HttpHeaders.authorizationHeader);
          seenApiVersion = req.headers.value('x-github-api-version');
          if (req.method == 'PATCH' && req.uri.path == '/gists/abc123') {
            final body = jsonDecode(await utf8.decoder.bind(req).join())
                as Map<String, dynamic>;
            final files = body['files'] as Map<String, dynamic>;
            final fileMap = files['sync.json'] as Map<String, dynamic>;
            gistContent = fileMap['content'] as String;
            req.response.statusCode = HttpStatus.ok;
            req.response.write('{"id":"abc123"}');
            await req.response.close();
          } else if (req.method == 'GET' && req.uri.path == '/gists/abc123') {
            req.response.statusCode = HttpStatus.ok;
            req.response.write(jsonEncode(<String, dynamic>{
              'id': 'abc123',
              'files': <String, dynamic>{
                'sync.json': <String, dynamic>{
                  'content': gistContent ?? '{}',
                },
              },
            }));
            await req.response.close();
          }
        });

        final provider = GitHubGistSyncProvider(
          gistId: 'abc123',
          personalAccessToken: 'test_pat_token',
          fileName: 'sync.json',
          apiBaseUrl: 'http://127.0.0.1:${server.port}',
        );

        const bundle = SyncBundle(
          updatedAt: '2026-11-30T15:05:00Z',
          subscriptionUrls: <String>['https://example.com/sub.yaml'],
          selectedNodes: <String, String>{'AI': 'US-1'},
        );

        final patchPayload = provider.buildPatchPayload(bundle);
        expect(
          ((patchPayload['files'] as Map<String, dynamic>)['sync.json']
              as Map<String, dynamic>)['content'],
          contains('"AI": "US-1"'),
        );

        await provider.push(bundle);
        expect(seenAuth, 'Bearer test_pat_token');
        expect(seenApiVersion, '2022-11-28');

        final pulled = await provider.pull();
        expect(pulled.subscriptionUrls, <String>['https://example.com/sub.yaml']);
        expect(pulled.selectedNodes['AI'], 'US-1');
      }, _PassthroughHttpOverrides());
    });

    test('builds HTTPS Bearer headers and executes PUT/GET', () async {
      await HttpOverrides.runWithHttpOverrides(() async {
        String? body;
        final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
        addTearDown(() => server.close(force: true));

        server.listen((HttpRequest req) async {
          if (req.headers.value('x-sync-token') != 'my-token') {
            req.response.statusCode = HttpStatus.unauthorized;
            await req.response.close();
            return;
          }
          if (req.method == 'PUT') {
            body = await utf8.decoder.bind(req).join();
            req.response.statusCode = HttpStatus.ok;
            await req.response.close();
          } else {
            req.response.statusCode = HttpStatus.ok;
            req.response.write(body ?? '{}');
            await req.response.close();
          }
        });

        final provider = HttpsSyncProvider(
          endpointUrl: 'http://127.0.0.1:${server.port}/bundle',
          token: 'my-token',
          authHeaderName: 'X-Sync-Token',
          authScheme: '',
        );

        const bundle = SyncBundle(
          updatedAt: '2026-11-30T15:10:00Z',
          userRules: <String>['DOMAIN,example.org,DIRECT'],
        );

        await provider.push(bundle);
        final pulled = await provider.pull();
        expect(pulled.userRules, <String>['DOMAIN,example.org,DIRECT']);
      }, _PassthroughHttpOverrides());
    });
  });
}
