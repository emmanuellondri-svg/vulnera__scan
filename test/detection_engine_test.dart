import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:path/path.dart' as p;
import 'package:vulnera_scan/core/signature_builder.dart';
import 'package:vulnera_scan/models/software_signature.dart';
import 'package:vulnera_scan/services/detection_engine.dart';
import 'package:vulnera_scan/services/folder_scanner_service.dart';

/// Construit les signatures à partir du manifeste de test, exactement comme
/// le fait `tool/signature_generator.dart`, puis les convertit au format
/// renvoyé par la vue Supabase `signature_catalog`.
Future<List<SoftwareSignature>> loadTestSignatures() async {
  final manifest =
      jsonDecode(await File('tool/test_manifest.json').readAsString())
          as Map<String, dynamic>;
  final result = <SoftwareSignature>[];
  var i = 0;
  for (final e in (manifest['signatures'] as List).cast<Map<String, dynamic>>()) {
    final g = await SignatureBuilder.build(
      folder: Directory(p.join('test_data', 'references', e['path'] as String)),
      softwareName: e['name'] as String,
      vendor: e['vendor'] as String,
      version: e['version'] as String,
      keyFiles: (e['keys'] as List).cast<String>(),
    );
    final vulns = ((e['vulnerabilities'] as List?) ?? const [])
        .cast<Map<String, dynamic>>()
        .map((v) => {...v, 'id': '${v['cve_id']}-$i'})
        .toList();
    result.add(
      SoftwareSignature.fromJson({
        ...g.toJson(),
        'signature_id': 'sig-${i++}',
        'updated_at': '2026-12-01T00:00:00Z',
        'vulnerabilities': vulns,
      }),
    );
  }
  return result;
}

void main() {
  late List<SoftwareSignature> signatures;
  late FolderIndex index;

  setUpAll(() async {
    signatures = await loadTestSignatures();
    index = await FolderScannerService().buildIndex(
      p.join('test_data', 'Program Files'),
    );
  });

  Future<Map<String, String>> detectNames({double threshold = 0.9}) async {
    final results = await DetectionEngine().detect(
      index,
      signatures,
      threshold: threshold,
    );
    return {
      for (final r in results)
        p.basename(r.installPath): r.signature.displayName,
    };
  }

  test('indexe toute l\'arborescence', () {
    expect(index.fileCount, greaterThan(60));
    expect(index.topLevelDirectories.length, 5);
  });

  test('identifie la bonne version grâce aux empreintes SHA-256', () async {
    final found = await detectNames();
    // Même structure que 24.09, mais les empreintes désignent 24.06.
    expect(found['7-Zip'], '7-Zip 24.06');
    expect(found['Notepad++'], 'Notepad++ 8.5.6');
  });

  test('détecte un logiciel installé dans un sous-dossier (VideoLAN/VLC)', () async {
    final found = await detectNames();
    expect(found['VLC'], 'VLC media player 3.0.21');
  });

  test('tolère un fichier manquant selon le seuil', () async {
    // WinRAR.chm a été supprimé de l'installation de test.
    expect((await detectNames(threshold: 0.9))['WinRAR'], 'WinRAR 6.22');
    expect((await detectNames(threshold: 1.0))['WinRAR'], isNull);
  });

  test('signale les vulnérabilités et les dossiers inconnus', () async {
    final engine = DetectionEngine();
    final results = await engine.detect(index, signatures);
    final vulnerable = results.where((r) => r.isVulnerable).map(
      (r) => r.signature.displayName,
    );
    expect(
      vulnerable,
      unorderedEquals(['7-Zip 24.06', 'WinRAR 6.22', 'Notepad++ 8.5.6']),
    );
    final winrar = results.firstWhere((r) => r.signature.softwareName == 'WinRAR');
    expect(winrar.missingEntries, ['winrar.chm']);
    expect(winrar.vulnerabilities.map((v) => v.cveId), contains('CVE-2023-38831'));

    final unknown = engine.unknownFolders(index, results).map(p.basename);
    expect(unknown, ['MonOutilMaison']);
  });

  test('un fichier clé modifié empêche la détection de la version', () async {
    final tmp = await Directory.systemTemp.createTemp('vulnera_test');
    addTearDown(() => tmp.delete(recursive: true));
    final ref = Directory(p.join('test_data', 'references', '7-Zip 24.06'));
    await for (final e in ref.list(recursive: true)) {
      if (e is File) {
        final dest = File(p.join(tmp.path, p.relative(e.path, from: ref.path)));
        await dest.parent.create(recursive: true);
        await e.copy(dest.path);
      }
    }
    await File(p.join(tmp.path, '7z.dll')).writeAsString('binaire modifié');
    final idx = await FolderScannerService().buildIndex(tmp.path);
    final results = await DetectionEngine().detect(idx, signatures);
    expect(results, isEmpty);
  });
}
