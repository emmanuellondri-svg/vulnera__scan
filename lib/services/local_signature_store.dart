import 'dart:convert';
import 'dart:io';

import 'package:path/path.dart' as p;
import 'package:path_provider/path_provider.dart';

import '../models/software_signature.dart';
import '../models/sync_result.dart';

/// Contenu de la copie locale de la base de signatures.
class LocalSignatureDb {
  const LocalSignatureDb({
    required this.signatures,
    required this.remoteVersion,
    required this.syncedAt,
  });

  final List<SoftwareSignature> signatures;

  /// Version de la base distante au moment de la dernière synchronisation.
  final SignatureDbVersion? remoteVersion;
  final DateTime? syncedAt;

  static const empty = LocalSignatureDb(
    signatures: [],
    remoteVersion: null,
    syncedAt: null,
  );
}

/// Persiste la copie locale de la base de signatures dans un fichier JSON
/// situé dans le dossier de données de l'application
/// (ex. `%APPDATA%\com.example\vulnera_scan\signatures_db.json`).
class LocalSignatureStore {
  LocalSignatureStore({Future<Directory> Function()? directoryProvider})
    : _directoryProvider = directoryProvider ?? getApplicationSupportDirectory;

  static const _fileName = 'signatures_db.json';
  static const _formatVersion = 1;

  final Future<Directory> Function() _directoryProvider;

  Future<File> _file() async {
    final dir = await _directoryProvider();
    await dir.create(recursive: true);
    return File(p.join(dir.path, _fileName));
  }

  Future<String> location() async => (await _file()).path;

  Future<LocalSignatureDb> load() async {
    final file = await _file();
    if (!await file.exists()) return LocalSignatureDb.empty;
    try {
      final json =
          jsonDecode(await file.readAsString()) as Map<String, dynamic>;
      return LocalSignatureDb(
        signatures: (json['signatures'] as List)
            .map(
              (e) =>
                  SoftwareSignature.fromJson(Map<String, dynamic>.from(e as Map)),
            )
            .toList(),
        remoteVersion: json['remote_version'] == null
            ? null
            : SignatureDbVersion.fromJson(
                Map<String, dynamic>.from(json['remote_version'] as Map),
              ),
        syncedAt: DateTime.tryParse(json['synced_at']?.toString() ?? ''),
      );
    } on FormatException {
      // Fichier corrompu : on repart d'une base vide (une synchro le recréera).
      return LocalSignatureDb.empty;
    }
  }

  /// Écriture atomique : fichier temporaire puis renommage, pour ne jamais
  /// laisser une base locale à moitié écrite.
  Future<void> save(LocalSignatureDb db) async {
    final file = await _file();
    final tmp = File('${file.path}.tmp');
    final content = const JsonEncoder.withIndent('  ').convert({
      'format_version': _formatVersion,
      'synced_at': db.syncedAt?.toIso8601String(),
      'remote_version': db.remoteVersion?.toJson(),
      'signatures': db.signatures.map((s) => s.toJson()).toList(),
    });
    await tmp.writeAsString(content, flush: true);
    await tmp.rename(file.path);
  }
}
