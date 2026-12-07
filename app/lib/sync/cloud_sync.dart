import 'dart:convert';
import 'dart:io';

/// Redacts credentials, query parameters, and token-like path segments from a URL
/// so secrets are never exposed in UI logs or telemetry.
String redactSecretUrl(String rawUrl) {
  final trimmed = rawUrl.trim();
  if (trimmed.isEmpty) return '';
  final uri = Uri.tryParse(trimmed);
  if (uri == null || !uri.hasScheme || uri.host.isEmpty) {
    return '<redacted-url>';
  }
  final redactedSegments = uri.pathSegments.map((seg) {
    final looksSecret = seg.length >= 16 &&
        RegExp(r'^[A-Za-z0-9._-]+$').hasMatch(seg);
    return looksSecret ? '***' : seg;
  }).toList(growable: false);
  final path = redactedSegments.isEmpty ? '' : '/${redactedSegments.join('/')}';
  final portPart = uri.hasPort ? ':${uri.port}' : '';
  final queryHint = uri.hasQuery ? '?***' : '';
  return '${uri.scheme}://${uri.host}$portPart$path$queryHint';
}

/// Cross-device sync payload containing subscription URLs, manual scene node
/// selections, and user rule overrides.
class SyncBundle {
  const SyncBundle({
    this.schemaVersion = 1,
    required this.updatedAt,
    this.deviceName = 'XiaobaoClash',
    this.subscriptionUrls = const <String>[],
    this.selectedNodes = const <String, String>{},
    this.userRules = const <String>[],
  });

  final int schemaVersion;
  final String updatedAt;
  final String deviceName;
  final List<String> subscriptionUrls;
  final Map<String, String> selectedNodes;
  final List<String> userRules;

  SyncBundle copyWith({
    int? schemaVersion,
    String? updatedAt,
    String? deviceName,
    List<String>? subscriptionUrls,
    Map<String, String>? selectedNodes,
    List<String>? userRules,
  }) {
    return SyncBundle(
      schemaVersion: schemaVersion ?? this.schemaVersion,
      updatedAt: updatedAt ?? this.updatedAt,
      deviceName: deviceName ?? this.deviceName,
      subscriptionUrls: subscriptionUrls ?? this.subscriptionUrls,
      selectedNodes: selectedNodes ?? this.selectedNodes,
      userRules: userRules ?? this.userRules,
    );
  }

  Map<String, dynamic> toJson() => <String, dynamic>{
        'schema_version': schemaVersion,
        'updated_at': updatedAt,
        'device_name': deviceName,
        'subscription_urls': subscriptionUrls,
        'selected_nodes': selectedNodes,
        'user_rules': userRules,
      };

  String toPrettyJson() => const JsonEncoder.withIndent('  ').convert(toJson());

  /// Safe one-line summary for UI logs (never leaks subscription tokens or secrets).
  String redactedSummary() {
    final subHosts = subscriptionUrls.map(redactSecretUrl).join(', ');
    return 'v$schemaVersion · ${subscriptionUrls.length} 订阅'
        '${subHosts.isNotEmpty ? ' ($subHosts)' : ''} · '
        '${selectedNodes.length} 场景选择 · ${userRules.length} 自定义规则';
  }

  factory SyncBundle.fromJson(Map<String, dynamic> json) {
    final rawUrls = json['subscription_urls'];
    final urls = rawUrls is List
        ? rawUrls
            .map((e) => e.toString().trim())
            .where((e) => e.isNotEmpty)
            .toList(growable: false)
        : const <String>[];

    final rawNodes = json['selected_nodes'];
    final nodes = <String, String>{};
    if (rawNodes is Map) {
      rawNodes.forEach((k, v) {
        final key = k.toString().trim();
        final val = v.toString().trim();
        if (key.isNotEmpty && val.isNotEmpty) {
          nodes[key] = val;
        }
      });
    }

    final rawRules = json['user_rules'];
    final rules = rawRules is List
        ? rawRules
            .map((e) => e.toString().trim())
            .where((e) => e.isNotEmpty)
            .toList(growable: false)
        : const <String>[];

    final rawVersion = json['schema_version'];
    final version = rawVersion is int
        ? rawVersion
        : (rawVersion is num ? rawVersion.toInt() : 1);

    return SyncBundle(
      schemaVersion: version,
      updatedAt: json['updated_at']?.toString() ??
          DateTime.now().toUtc().toIso8601String(),
      deviceName: json['device_name']?.toString() ?? 'XiaobaoClash',
      subscriptionUrls: urls,
      selectedNodes: Map<String, String>.unmodifiable(nodes),
      userRules: rules,
    );
  }

  factory SyncBundle.fromJsonString(String source) {
    final decoded = jsonDecode(source);
    if (decoded is! Map<String, dynamic>) {
      throw const FormatException('同步文件不是有效的 JSON 对象');
    }
    return SyncBundle.fromJson(decoded);
  }
}

/// Exception thrown by cloud sync providers without leaking credentials.
class CloudSyncException implements Exception {
  const CloudSyncException(this.message, {this.statusCode});

  final String message;
  final int? statusCode;

  @override
  String toString() =>
      statusCode != null ? '$message (HTTP $statusCode)' : message;
}

/// Pluggable backend interface for syncing `SyncBundle` across Android/Windows.
abstract class CloudSyncProvider {
  String get id;
  String get displayName;

  Future<void> push(SyncBundle bundle);
  Future<SyncBundle> pull();
  Future<bool> testConnection();
}

/// WebDAV sync provider using pure `dart:io` `HttpClient` (`GET` / `PUT` + Basic Auth).
class WebDavSyncProvider implements CloudSyncProvider {
  WebDavSyncProvider({
    required this.endpointUrl,
    required this.username,
    required this.password,
    this.timeout = const Duration(seconds: 15),
    HttpClient Function()? clientFactory,
  }) : _clientFactory = clientFactory ?? HttpClient.new;

  final String endpointUrl;
  final String username;
  final String password;
  final Duration timeout;
  final HttpClient Function() _clientFactory;

  @override
  String get id => 'webdav';

  @override
  String get displayName => 'WebDAV';

  Uri buildUri() {
    final uri = Uri.tryParse(endpointUrl.trim());
    if (uri == null ||
        !uri.hasScheme ||
        (uri.scheme != 'http' && uri.scheme != 'https')) {
      throw const CloudSyncException('WebDAV 地址必须为有效的 http/https URL');
    }
    return uri;
  }

  Map<String, String> buildHeaders({bool includeContentType = false}) {
    final headers = <String, String>{
      HttpHeaders.userAgentHeader: 'XiaobaoClash/0.1',
      HttpHeaders.acceptHeader: 'application/json',
    };
    if (username.isNotEmpty || password.isNotEmpty) {
      final token = base64Encode(utf8.encode('$username:$password'));
      headers[HttpHeaders.authorizationHeader] = 'Basic $token';
    }
    if (includeContentType) {
      headers[HttpHeaders.contentTypeHeader] = 'application/json; charset=utf-8';
    }
    return headers;
  }

  @override
  Future<void> push(SyncBundle bundle) async {
    final uri = buildUri();
    final bodyBytes = utf8.encode(bundle.toPrettyJson());
    final client = _clientFactory()..connectionTimeout = timeout;
    try {
      final req = await client.openUrl('PUT', uri).timeout(timeout);
      buildHeaders(includeContentType: true).forEach(req.headers.set);
      req.headers.contentLength = bodyBytes.length;
      req.add(bodyBytes);
      final res = await req.close().timeout(timeout);
      await res.drain<void>().timeout(timeout);
      if (res.statusCode < 200 || res.statusCode >= 300) {
        throw CloudSyncException('WebDAV 推送失败', statusCode: res.statusCode);
      }
    } finally {
      client.close(force: true);
    }
  }

  @override
  Future<SyncBundle> pull() async {
    final uri = buildUri();
    final client = _clientFactory()..connectionTimeout = timeout;
    try {
      final req = await client.getUrl(uri).timeout(timeout);
      buildHeaders().forEach(req.headers.set);
      final res = await req.close().timeout(timeout);
      final body = await utf8.decoder.bind(res).join().timeout(timeout);
      if (res.statusCode < 200 || res.statusCode >= 300) {
        throw CloudSyncException('WebDAV 拉取失败', statusCode: res.statusCode);
      }
      return SyncBundle.fromJsonString(body);
    } finally {
      client.close(force: true);
    }
  }

  @override
  Future<bool> testConnection() async {
    final uri = buildUri();
    final client = _clientFactory()..connectionTimeout = timeout;
    try {
      final req = await client.openUrl('HEAD', uri).timeout(timeout);
      buildHeaders().forEach(req.headers.set);
      final res = await req.close().timeout(timeout);
      await res.drain<void>().timeout(timeout);
      if (res.statusCode == 401 || res.statusCode == 403) {
        throw CloudSyncException('WebDAV 鉴权失败', statusCode: res.statusCode);
      }
      // 2xx or 404 (not yet pushed) both confirm endpoint + credentials work.
      if ((res.statusCode >= 200 && res.statusCode < 300) ||
          res.statusCode == 404) {
        return true;
      }
      if (res.statusCode == 405) {
        final getReq = await client.getUrl(uri).timeout(timeout);
        buildHeaders().forEach(getReq.headers.set);
        final getRes = await getReq.close().timeout(timeout);
        await getRes.drain<void>().timeout(timeout);
        return (getRes.statusCode >= 200 && getRes.statusCode < 300) ||
            getRes.statusCode == 404;
      }
      return false;
    } finally {
      client.close(force: true);
    }
  }

  @override
  String toString() =>
      'WebDavSyncProvider(endpoint=${redactSecretUrl(endpointUrl)}, user=$username, password=***)';
}

/// Generic self-hosted HTTPS JSON endpoint sync provider (Bearer or custom header token).
class HttpsSyncProvider implements CloudSyncProvider {
  HttpsSyncProvider({
    required this.endpointUrl,
    this.token = '',
    this.authHeaderName = HttpHeaders.authorizationHeader,
    this.authScheme = 'Bearer',
    this.pushMethod = 'PUT',
    this.timeout = const Duration(seconds: 15),
    HttpClient Function()? clientFactory,
  }) : _clientFactory = clientFactory ?? HttpClient.new;

  final String endpointUrl;
  final String token;
  final String authHeaderName;
  final String authScheme;
  final String pushMethod;
  final Duration timeout;
  final HttpClient Function() _clientFactory;

  @override
  String get id => 'https';

  @override
  String get displayName => '自建 HTTPS';

  Uri buildUri() {
    final uri = Uri.tryParse(endpointUrl.trim());
    if (uri == null ||
        !uri.hasScheme ||
        (uri.scheme != 'http' && uri.scheme != 'https')) {
      throw const CloudSyncException('HTTPS 端点必须为有效的 http/https URL');
    }
    return uri;
  }

  Map<String, String> buildHeaders({bool includeContentType = false}) {
    final headers = <String, String>{
      HttpHeaders.userAgentHeader: 'XiaobaoClash/0.1',
      HttpHeaders.acceptHeader: 'application/json',
    };
    final trimmedToken = token.trim();
    if (trimmedToken.isNotEmpty) {
      final headerKey = authHeaderName.trim().isEmpty
          ? HttpHeaders.authorizationHeader
          : authHeaderName.trim();
      final scheme = authScheme.trim();
      headers[headerKey] =
          scheme.isEmpty ? trimmedToken : '$scheme $trimmedToken';
    }
    if (includeContentType) {
      headers[HttpHeaders.contentTypeHeader] = 'application/json; charset=utf-8';
    }
    return headers;
  }

  @override
  Future<void> push(SyncBundle bundle) async {
    final uri = buildUri();
    final bodyBytes = utf8.encode(bundle.toPrettyJson());
    final method = pushMethod.toUpperCase() == 'POST' ? 'POST' : 'PUT';
    final client = _clientFactory()..connectionTimeout = timeout;
    try {
      final req = await client.openUrl(method, uri).timeout(timeout);
      buildHeaders(includeContentType: true).forEach(req.headers.set);
      req.headers.contentLength = bodyBytes.length;
      req.add(bodyBytes);
      final res = await req.close().timeout(timeout);
      await res.drain<void>().timeout(timeout);
      if (res.statusCode < 200 || res.statusCode >= 300) {
        throw CloudSyncException('HTTPS 推送失败', statusCode: res.statusCode);
      }
    } finally {
      client.close(force: true);
    }
  }

  @override
  Future<SyncBundle> pull() async {
    final uri = buildUri();
    final client = _clientFactory()..connectionTimeout = timeout;
    try {
      final req = await client.getUrl(uri).timeout(timeout);
      buildHeaders().forEach(req.headers.set);
      final res = await req.close().timeout(timeout);
      final body = await utf8.decoder.bind(res).join().timeout(timeout);
      if (res.statusCode < 200 || res.statusCode >= 300) {
        throw CloudSyncException('HTTPS 拉取失败', statusCode: res.statusCode);
      }
      return SyncBundle.fromJsonString(body);
    } finally {
      client.close(force: true);
    }
  }

  @override
  Future<bool> testConnection() async {
    final uri = buildUri();
    final client = _clientFactory()..connectionTimeout = timeout;
    try {
      final req = await client.getUrl(uri).timeout(timeout);
      buildHeaders().forEach(req.headers.set);
      final res = await req.close().timeout(timeout);
      await res.drain<void>().timeout(timeout);
      if (res.statusCode == 401 || res.statusCode == 403) {
        throw CloudSyncException('HTTPS Token 鉴权失败', statusCode: res.statusCode);
      }
      return (res.statusCode >= 200 && res.statusCode < 300) ||
          res.statusCode == 404;
    } finally {
      client.close(force: true);
    }
  }

  @override
  String toString() =>
      'HttpsSyncProvider(endpoint=${redactSecretUrl(endpointUrl)}, header=$authHeaderName, token=***)';
}

/// GitHub Gist sync provider using pure `dart:io` `HttpClient` (`GET` / `PATCH` with PAT).
class GitHubGistSyncProvider implements CloudSyncProvider {
  GitHubGistSyncProvider({
    required this.gistId,
    required this.personalAccessToken,
    this.fileName = 'xiaobao_clash_sync.json',
    this.apiBaseUrl = 'https://api.github.com',
    this.timeout = const Duration(seconds: 15),
    HttpClient Function()? clientFactory,
  }) : _clientFactory = clientFactory ?? HttpClient.new;

  final String gistId;
  final String personalAccessToken;
  final String fileName;
  final String apiBaseUrl;
  final Duration timeout;
  final HttpClient Function() _clientFactory;

  @override
  String get id => 'github_gist';

  @override
  String get displayName => 'GitHub Gist';

  Uri buildGistUri() {
    final cleanId = gistId.trim();
    if (cleanId.isEmpty) {
      throw const CloudSyncException('请填写 GitHub Gist ID');
    }
    final base = apiBaseUrl.trim().replaceAll(RegExp(r'/+$'), '');
    final uri = Uri.tryParse('$base/gists/${Uri.encodeComponent(cleanId)}');
    if (uri == null || !uri.hasScheme) {
      throw const CloudSyncException('无效的 GitHub API 地址');
    }
    return uri;
  }

  Map<String, String> buildHeaders({bool includeContentType = false}) {
    final pat = personalAccessToken.trim();
    if (pat.isEmpty) {
      throw const CloudSyncException('请填写 GitHub Personal Access Token (gist 权限)');
    }
    final headers = <String, String>{
      HttpHeaders.userAgentHeader: 'XiaobaoClash/0.1',
      HttpHeaders.acceptHeader: 'application/vnd.github+json',
      HttpHeaders.authorizationHeader: 'Bearer $pat',
      'X-GitHub-Api-Version': '2022-11-28',
    };
    if (includeContentType) {
      headers[HttpHeaders.contentTypeHeader] = 'application/json; charset=utf-8';
    }
    return headers;
  }

  Map<String, dynamic> buildPatchPayload(SyncBundle bundle) {
    final targetFile =
        fileName.trim().isEmpty ? 'xiaobao_clash_sync.json' : fileName.trim();
    return <String, dynamic>{
      'files': <String, dynamic>{
        targetFile: <String, String>{
          'content': bundle.toPrettyJson(),
        },
      },
    };
  }

  @override
  Future<void> push(SyncBundle bundle) async {
    final uri = buildGistUri();
    final bodyBytes = utf8.encode(jsonEncode(buildPatchPayload(bundle)));
    final client = _clientFactory()..connectionTimeout = timeout;
    try {
      final req = await client.openUrl('PATCH', uri).timeout(timeout);
      buildHeaders(includeContentType: true).forEach(req.headers.set);
      req.headers.contentLength = bodyBytes.length;
      req.add(bodyBytes);
      final res = await req.close().timeout(timeout);
      await res.drain<void>().timeout(timeout);
      if (res.statusCode < 200 || res.statusCode >= 300) {
        throw CloudSyncException('GitHub Gist 推送失败', statusCode: res.statusCode);
      }
    } finally {
      client.close(force: true);
    }
  }

  @override
  Future<SyncBundle> pull() async {
    final uri = buildGistUri();
    final client = _clientFactory()..connectionTimeout = timeout;
    try {
      final req = await client.getUrl(uri).timeout(timeout);
      buildHeaders().forEach(req.headers.set);
      final res = await req.close().timeout(timeout);
      final body = await utf8.decoder.bind(res).join().timeout(timeout);
      if (res.statusCode < 200 || res.statusCode >= 300) {
        throw CloudSyncException('GitHub Gist 拉取失败', statusCode: res.statusCode);
      }
      final decoded = jsonDecode(body);
      if (decoded is! Map<String, dynamic>) {
        throw const CloudSyncException('GitHub Gist 返回格式异常');
      }
      final files = decoded['files'];
      if (files is! Map<String, dynamic>) {
        throw const CloudSyncException('Gist 中未包含 files 字段');
      }
      final targetFile =
          fileName.trim().isEmpty ? 'xiaobao_clash_sync.json' : fileName.trim();
      final fileObj = files[targetFile];
      if (fileObj is! Map<String, dynamic>) {
        throw CloudSyncException('Gist 中未找到目标文件: $targetFile');
      }
      final content = fileObj['content']?.toString();
      if (content == null || content.trim().isEmpty) {
        throw CloudSyncException('Gist 文件内容为空: $targetFile');
      }
      return SyncBundle.fromJsonString(content);
    } finally {
      client.close(force: true);
    }
  }

  @override
  Future<bool> testConnection() async {
    final uri = buildGistUri();
    final client = _clientFactory()..connectionTimeout = timeout;
    try {
      final req = await client.getUrl(uri).timeout(timeout);
      buildHeaders().forEach(req.headers.set);
      final res = await req.close().timeout(timeout);
      await res.drain<void>().timeout(timeout);
      if (res.statusCode == 401 || res.statusCode == 403) {
        throw CloudSyncException('GitHub PAT 鉴权失败', statusCode: res.statusCode);
      }
      return res.statusCode >= 200 && res.statusCode < 300;
    } finally {
      client.close(force: true);
    }
  }

  @override
  String toString() =>
      'GitHubGistSyncProvider(gistId=$gistId, file=$fileName, pat=***)';
}
