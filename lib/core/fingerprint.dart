// Fonctions d'empreinte d'un dossier d'installation.
//
// Ce fichier est volontairement écrit en Dart "pur" (aucun import Flutter)
// afin d'être partagé entre l'application et l'outil en ligne de commande
// `tool/signature_generator.dart`.

import 'dart:convert';
import 'dart:io';

import 'package:crypto/crypto.dart';
import 'package:path/path.dart' as p;

class Fingerprint {
  Fingerprint._();

  /// Normalise un chemin relatif : séparateurs `/`, minuscules,
  /// sans `./` ni `/` en tête. Les dossiers se terminent par `/`.
  static String normalize(String relativePath, {bool isDirectory = false}) {
    var s = relativePath.replaceAll('\\', '/').toLowerCase().trim();
    while (s.startsWith('./')) {
      s = s.substring(2);
    }
    while (s.startsWith('/')) {
      s = s.substring(1);
    }
    if (isDirectory && s.isNotEmpty && !s.endsWith('/')) s = '$s/';
    return s;
  }

  static bool isDirectoryEntry(String normalizedPath) =>
      normalizedPath.endsWith('/');

  /// Liste récursivement la structure d'un dossier (chemins relatifs
  /// normalisés, triés). Les dossiers sont suffixés par `/`.
  static Future<List<String>> listStructure(
    Directory root, {
    bool includeDirectories = true,
  }) async {
    final result = <String>[];
    final rootPath = root.absolute.path;
    await for (final entity in root.list(recursive: true, followLinks: false)) {
      final rel = p.relative(entity.path, from: rootPath);
      if (entity is Directory) {
        if (includeDirectories) result.add(normalize(rel, isDirectory: true));
      } else if (entity is File) {
        result.add(normalize(rel));
      }
    }
    result.sort();
    return result;
  }

  /// SHA-256 (hexadécimal) du contenu d'un fichier.
  static Future<String> sha256OfFile(File file) async {
    final digest = await sha256.bind(file.openRead()).first;
    return digest.toString();
  }

  /// Empreinte globale d'une structure : SHA-256 de la liste triée des chemins.
  static String structureHash(Iterable<String> normalizedPaths) {
    final sorted = normalizedPaths.toList()..sort();
    return sha256.convert(utf8.encode(sorted.join('\n'))).toString();
  }
}
