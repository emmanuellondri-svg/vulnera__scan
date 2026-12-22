import 'dart:io';

import 'package:path/path.dart' as p;

import '../core/fingerprint.dart';
import '../models/scan_report.dart';

/// Index en mémoire d'une arborescence scannée.
class FolderIndex {
  FolderIndex(this.rootPath);

  final String rootPath;

  /// Tous les chemins relatifs normalisés (dossiers suffixés par `/`).
  final Set<String> entries = {};

  /// Chemin normalisé -> chemin absolu réel (fichiers uniquement).
  final Map<String, String> absoluteFiles = {};

  /// Nom de l'élément (dernier segment) -> chemins normalisés.
  /// Permet de retrouver rapidement les occurrences du fichier "ancre"
  /// d'une signature, quelle que soit sa profondeur.
  final Map<String, List<String>> byName = {};

  /// Sous-dossiers de premier niveau : chemin normalisé -> chemin absolu.
  final Map<String, String> topLevelDirectories = {};

  final List<String> errors = [];
  int fileCount = 0;
  int directoryCount = 0;

  static String nameOf(String normalized) {
    final trimmed = normalized.endsWith('/')
        ? normalized.substring(0, normalized.length - 1)
        : normalized;
    final i = trimmed.lastIndexOf('/');
    final name = i < 0 ? trimmed : trimmed.substring(i + 1);
    return normalized.endsWith('/') ? '$name/' : name;
  }

  void add(String normalized, {String? absolutePath}) {
    entries.add(normalized);
    byName.putIfAbsent(nameOf(normalized), () => []).add(normalized);
    if (absolutePath != null) absoluteFiles[normalized] = absolutePath;
  }

  String absolutePathOf(String normalizedRelativeDir) {
    if (normalizedRelativeDir.isEmpty) return rootPath;
    return p.normalize(p.join(rootPath, normalizedRelativeDir));
  }
}

/// Parcourt récursivement un dossier et construit un [FolderIndex].
///
/// Le parcours est fait "à la main" (dossier par dossier) pour pouvoir :
///  - ignorer les dossiers inaccessibles sans interrompre le scan,
///  - publier la progression,
///  - annuler le scan à tout moment.
class FolderScannerService {
  Future<FolderIndex> buildIndex(
    String rootPath, {
    void Function(ScanProgress progress)? onProgress,
    bool Function()? isCancelled,
  }) async {
    final root = Directory(rootPath);
    if (!await root.exists()) {
      throw FileSystemException('Dossier introuvable', rootPath);
    }
    final index = FolderIndex(p.normalize(root.absolute.path));
    final pending = <Directory>[root];
    var lastReport = DateTime.now();

    while (pending.isNotEmpty) {
      if (isCancelled?.call() ?? false) break;
      final dir = pending.removeLast();
      List<FileSystemEntity> children;
      try {
        children = await dir.list(followLinks: false).toList();
      } on FileSystemException catch (e) {
        index.errors.add('${dir.path} : ${e.osError?.message ?? e.message}');
        continue;
      }
      for (final entity in children) {
        final rel = p.relative(entity.path, from: index.rootPath);
        if (entity is Directory) {
          final norm = Fingerprint.normalize(rel, isDirectory: true);
          index.add(norm);
          index.directoryCount++;
          if (!norm.substring(0, norm.length - 1).contains('/')) {
            index.topLevelDirectories[norm] = entity.path;
          }
          pending.add(entity);
        } else if (entity is File) {
          index.add(Fingerprint.normalize(rel), absolutePath: entity.path);
          index.fileCount++;
        }
      }
      final now = DateTime.now();
      if (onProgress != null &&
          now.difference(lastReport).inMilliseconds > 80) {
        lastReport = now;
        onProgress(
          ScanProgress(
            phase: 'Indexation des fichiers',
            filesScanned: index.fileCount,
            directoriesScanned: index.directoryCount,
            currentPath: dir.path,
          ),
        );
      }
    }
    return index;
  }
}
