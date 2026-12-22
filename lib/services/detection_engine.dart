import 'dart:io';

import '../core/fingerprint.dart';
import '../models/scan_report.dart';
import '../models/software_signature.dart';
import 'folder_scanner_service.dart';

class DetectionEngine {
  DetectionEngine({Future<String> Function(String absolutePath)? hasher})
    : _hasher = hasher ?? ((path) => Fingerprint.sha256OfFile(File(path)));

  final Future<String> Function(String absolutePath) _hasher;

  Future<List<DetectionResult>> detect(
    FolderIndex index,
    List<SoftwareSignature> signatures, {
    double threshold = 0.9,
    bool Function()? isCancelled,
  }) async {
    final hashCache = <String, String>{};
    final candidates = <String, List<DetectionResult>>{};

    for (final sig in signatures) {
      if (isCancelled?.call() ?? false) break;
      if (sig.structure.isEmpty) continue;
      final anchor = _anchorOf(sig);
      final occurrences = index.byName[FolderIndex.nameOf(anchor)] ?? const [];

      for (final occurrence in occurrences) {
        if (occurrence != anchor && !occurrence.endsWith('/$anchor')) continue;
        final prefix = occurrence.substring(0, occurrence.length - anchor.length);

        final missing = <String>[];
        for (final entry in sig.structure) {
          if (!index.entries.contains('$prefix$entry')) missing.add(entry);
        }
        final matched = sig.structure.length - missing.length;
        final score = matched / sig.structure.length;
        if (score < threshold) continue;

        var hashOk = true;
        for (final h in sig.fileHashes.entries) {
          final abs = index.absoluteFiles['$prefix${h.key}'];
          if (abs == null) {
            hashOk = false;
            break;
          }
          final actual = hashCache[abs] ??= await _safeHash(abs);
          if (actual != h.value.toLowerCase()) {
            hashOk = false;
            break;
          }
        }
        if (!hashOk) continue; // même structure mais autre version

        candidates
            .putIfAbsent(prefix, () => [])
            .add(
              DetectionResult(
                installPath: _installPath(index, occurrence, anchor, prefix),
                relativePath: prefix,
                signature: sig,
                score: score,
                matchedEntries: matched,
                missingEntries: missing,
                hashVerified: sig.fileHashes.isNotEmpty,
              ),
            );
      }
    }

    final results = candidates.values.map(_best).toList()
      ..sort((a, b) {
        final v = (b.isVulnerable ? 1 : 0) - (a.isVulnerable ? 1 : 0);
        return v != 0 ? v : a.installPath.compareTo(b.installPath);
      });
    return results;
  }

  /// Sous-dossiers de premier niveau qui ne contiennent aucun logiciel détecté.
  List<String> unknownFolders(FolderIndex index, List<DetectionResult> found) {
    final prefixes = found.map((d) => d.relativePath).toList();
    if (prefixes.contains('')) return const [];
    final unknown = index.topLevelDirectories.entries
        .where((top) => !prefixes.any((d) => d.startsWith(top.key)))
        .map((top) => top.value)
        .toList()
      ..sort();
    return unknown;
  }

  /// Chemin absolu du dossier d'installation en conservant la casse réelle.
  static String _installPath(
    FolderIndex index,
    String occurrence,
    String anchor,
    String prefix,
  ) {
    final abs = index.absoluteFiles[occurrence];
    if (abs != null && abs.length > anchor.length) {
      var dir = abs.substring(0, abs.length - anchor.length);
      while (dir.endsWith('/') || dir.endsWith('\\')) {
        dir = dir.substring(0, dir.length - 1);
      }
      return dir;
    }
    return index.absolutePathOf(prefix);
  }

  Future<String> _safeHash(String path) async {
    try {
      return await _hasher(path);
    } on FileSystemException {
      return '';
    }
  }

  static String _anchorOf(SoftwareSignature sig) {
    if (sig.fileHashes.isNotEmpty) {
      final keys = sig.fileHashes.keys.toList()..sort();
      return keys.first;
    }
    final files = sig.structure.where((e) => !e.endsWith('/')).toList();
    if (files.isEmpty) return sig.structure.first;
    // Le fichier dont le nom est le plus long est généralement le plus
    // discriminant (moins d'occurrences dans l'index).
    files.sort(
      (a, b) =>
          FolderIndex.nameOf(b).length.compareTo(FolderIndex.nameOf(a).length),
    );
    return files.first;
  }

  static DetectionResult _best(List<DetectionResult> list) {
    list.sort((a, b) {
      if (a.hashVerified != b.hashVerified) return a.hashVerified ? -1 : 1;
      final s = b.score.compareTo(a.score);
      if (s != 0) return s;
      return b.signature.structure.length.compareTo(
        a.signature.structure.length,
      );
    });
    return list.first;
  }
}
