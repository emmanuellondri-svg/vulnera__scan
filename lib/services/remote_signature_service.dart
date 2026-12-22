import 'package:supabase/supabase.dart';

import '../models/software_signature.dart';
import '../models/sync_result.dart';

/// Accès à la base de signatures en ligne (Supabase).
class RemoteSignatureService {
  SupabaseClient? _client;
  String? _clientKey;

  SupabaseClient _clientFor(String url, String anonKey) {
    final key = '$url|$anonKey';
    if (_client == null || _clientKey != key) {
      _client?.dispose();
      _client = SupabaseClient(url, anonKey);
      _clientKey = key;
    }
    return _client!;
  }

  /// Version de la base distante (nombre de signatures + date de dernière
  /// modification), via la fonction SQL `signature_db_version()`.
  Future<SignatureDbVersion> fetchVersion(String url, String anonKey) async {
    final res = await _clientFor(url, anonKey).rpc('signature_db_version');
    final row = res is List ? res.first : res;
    return SignatureDbVersion.fromJson(Map<String, dynamic>.from(row as Map));
  }

  /// Télécharge toutes les signatures depuis la vue `signature_catalog`,
  /// par pages de 1000 lignes.
  Future<List<SoftwareSignature>> fetchAll(String url, String anonKey) async {
    const pageSize = 1000;
    final client = _clientFor(url, anonKey);
    final result = <SoftwareSignature>[];
    var from = 0;
    while (true) {
      final rows = await client
          .from('signature_catalog')
          .select()
          .order('signature_id')
          .range(from, from + pageSize - 1);
      result.addAll(
        rows.map((r) => SoftwareSignature.fromJson(Map<String, dynamic>.from(r))),
      );
      if (rows.length < pageSize) break;
      from += pageSize;
    }
    return result;
  }

  void dispose() => _client?.dispose();
}
