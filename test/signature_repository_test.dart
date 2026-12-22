import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:vulnera_scan/models/software_signature.dart';
import 'package:vulnera_scan/models/sync_result.dart';
import 'package:vulnera_scan/repositories/signature_repository.dart';
import 'package:vulnera_scan/services/local_signature_store.dart';
import 'package:vulnera_scan/services/remote_signature_service.dart';

/// Faux service distant : simule la base Supabase en mémoire.
class FakeRemote extends RemoteSignatureService {
  List<SoftwareSignature> rows = [];
  int fetchAllCalls = 0;

  @override
  Future<SignatureDbVersion> fetchVersion(String url, String anonKey) async =>
      SignatureDbVersion(
        count: rows.length,
        lastUpdate: rows.isEmpty
            ? null
            : rows.map((r) => r.updatedAt).reduce((a, b) => a.isAfter(b) ? a : b),
      );

  @override
  Future<List<SoftwareSignature>> fetchAll(String url, String anonKey) async {
    fetchAllCalls++;
    return List.of(rows);
  }
}

SoftwareSignature sig(String id, String version, DateTime updated) =>
    SoftwareSignature.fromJson({
      'signature_id': id,
      'software_name': 'Demo',
      'vendor': 'Test',
      'version': version,
      'structure': ['demo.exe'],
      'file_hashes': {},
      'structure_hash': 'x',
      'updated_at': updated.toIso8601String(),
      'vulnerabilities': [],
    });

void main() {
  late Directory tmp;
  late FakeRemote remote;
  late SignatureRepository repo;

  setUp(() async {
    tmp = await Directory.systemTemp.createTemp('vulnera_repo');
    remote = FakeRemote();
    repo = SignatureRepository(
      remote: remote,
      local: LocalSignatureStore(directoryProvider: () async => tmp),
    );
    await repo.loadLocal();
  });

  tearDown(() => tmp.delete(recursive: true));

  test('première synchro, synchro inutile, puis différentiel', () async {
    final t1 = DateTime.utc(2026, 12, 1);
    remote.rows = [sig('a', '1.0', t1), sig('b', '2.0', t1)];

    final r1 = await repo.synchronize('u', 'k');
    expect(r1.added, 2);
    expect(repo.signatures.length, 2);

    // Rien n'a changé côté serveur : pas de téléchargement complet.
    final r2 = await repo.synchronize('u', 'k');
    expect(r2.upToDate, isTrue);
    expect(remote.fetchAllCalls, 1);
    expect(await repo.isUpdateAvailable('u', 'k'), isFalse);

    // Modification de 'a', suppression de 'b', ajout de 'c'.
    final t2 = DateTime.utc(2026, 12, 2);
    remote.rows = [sig('a', '1.0', t2), sig('c', '3.0', t2)];
    expect(await repo.isUpdateAvailable('u', 'k'), isTrue);
    final r3 = await repo.synchronize('u', 'k');
    expect((r3.added, r3.updated, r3.removed), (1, 1, 1));

    // La copie locale persiste sur disque.
    final reloaded = SignatureRepository(
      remote: remote,
      local: LocalSignatureStore(directoryProvider: () async => tmp),
    );
    await reloaded.loadLocal();
    expect(reloaded.signatures.map((s) => s.id), unorderedEquals(['a', 'c']));
  });
}
