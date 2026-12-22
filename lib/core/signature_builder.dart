// Génération de signatures à partir d'un dossier d'installation de référence.
// Dart pur : utilisé par l'application (onglet Générateur) et par
// l'outil en ligne de commande `tool/signature_generator.dart`.

import 'dart:convert';
import 'dart:io';

import 'package:path/path.dart' as p;

import 'fingerprint.dart';

class VulnerabilityDraft {
  VulnerabilityDraft({
    required this.cveId,
    required this.title,
    required this.severity,
    this.cvss,
    this.description = '',
    this.fixedVersion,
    this.referenceUrl,
  });

  final String cveId;
  final String title;
  final String severity; // LOW | MEDIUM | HIGH | CRITICAL
  final double? cvss;
  final String description;
  final String? fixedVersion;
  final String? referenceUrl;

  Map<String, dynamic> toJson() => {
    'cve_id': cveId,
    'title': title,
    'severity': severity,
    'cvss': cvss,
    'description': description,
    'fixed_version': fixedVersion,
    'reference_url': referenceUrl,
  };
}

class GeneratedSignature {
  GeneratedSignature({
    required this.softwareName,
    required this.vendor,
    required this.version,
    required this.structure,
    required this.fileHashes,
    required this.structureHash,
    this.vulnerabilities = const [],
  });

  final String softwareName;
  final String vendor;
  final String version;
  final List<String> structure;
  final Map<String, String> fileHashes;
  final String structureHash;
  final List<VulnerabilityDraft> vulnerabilities;

  int get fileCount => structure.where((e) => !e.endsWith('/')).length;

  Map<String, dynamic> toJson() => {
    'software_name': softwareName,
    'vendor': vendor,
    'version': version,
    'structure': structure,
    'file_hashes': fileHashes,
    'structure_hash': structureHash,
    'vulnerabilities': vulnerabilities.map((v) => v.toJson()).toList(),
  };

  String toPrettyJson() => const JsonEncoder.withIndent('  ').convert(toJson());

  /// Script SQL idempotent à exécuter dans le "SQL Editor" de Supabase.
  String toSql() {
    final b = StringBuffer()
      ..writeln('-- Signature : $softwareName $version ($vendor)')
      ..writeln('-- $fileCount fichiers, ${structure.length} éléments, '
          '${fileHashes.length} empreinte(s) SHA-256')
      ..writeln('with sw as (')
      ..writeln('  insert into public.software (name, vendor)')
      ..writeln('  values (${_q(softwareName)}, ${_q(vendor)})')
      ..writeln('  on conflict (name, vendor) do update set name = excluded.name')
      ..writeln('  returning id')
      ..writeln('), sig as (')
      ..writeln('  insert into public.signatures')
      ..writeln('    (software_id, version, structure, file_hashes, structure_hash)')
      ..writeln('  select sw.id, ${_q(version)},')
      ..writeln('    ${_q(jsonEncode(structure))}::jsonb,')
      ..writeln('    ${_q(jsonEncode(fileHashes))}::jsonb,')
      ..writeln('    ${_q(structureHash)}')
      ..writeln('  from sw')
      ..writeln('  on conflict (software_id, version) do update set')
      ..writeln('    structure = excluded.structure,')
      ..writeln('    file_hashes = excluded.file_hashes,')
      ..writeln('    structure_hash = excluded.structure_hash')
      ..writeln('  returning id')
      ..writeln(')');
    if (vulnerabilities.isEmpty) {
      b.writeln('select id from sig;');
    } else {
      b
        ..writeln('insert into public.vulnerabilities')
        ..writeln('  (signature_id, cve_id, title, severity, cvss, description,'
            ' fixed_version, reference_url)')
        ..writeln('select sig.id, v.* from sig, (values');
      for (var i = 0; i < vulnerabilities.length; i++) {
        final v = vulnerabilities[i];
        b.writeln(
          '  (${_q(v.cveId)}, ${_q(v.title)}, ${_q(v.severity)}, '
          '${v.cvss?.toStringAsFixed(1) ?? 'null'}::numeric, '
          '${_q(v.description)}, ${_qn(v.fixedVersion)}, '
          '${_qn(v.referenceUrl)})${i == vulnerabilities.length - 1 ? '' : ','}',
        );
      }
      b
        ..writeln(') as v(cve_id, title, severity, cvss, description,'
            ' fixed_version, reference_url)')
        ..writeln('on conflict (signature_id, cve_id) do update set')
        ..writeln('  title = excluded.title, severity = excluded.severity,')
        ..writeln('  cvss = excluded.cvss, description = excluded.description,')
        ..writeln('  fixed_version = excluded.fixed_version,')
        ..writeln('  reference_url = excluded.reference_url;');
    }
    return b.toString();
  }

  static String _q(String s) => "'${s.replaceAll("'", "''")}'";
  static String _qn(String? s) => s == null || s.isEmpty ? 'null' : _q(s);
}

class SignatureBuilder {
  /// Extensions considérées comme "fichiers clés" par défaut.
  static const keyExtensions = {'.exe', '.dll', '.so', '.bin', '.sys', '.jar'};

  /// Propose automatiquement les fichiers clés à empreinter : les binaires
  /// les moins profonds (au plus [max]).
  static List<String> suggestKeyFiles(List<String> structure, {int max = 3}) {
    final binaries = structure
        .where((e) => !e.endsWith('/'))
        .where((e) => keyExtensions.contains(p.extension(e).toLowerCase()))
        .toList()
      ..sort((a, b) {
        final d = '/'.allMatches(a).length.compareTo('/'.allMatches(b).length);
        return d != 0 ? d : a.compareTo(b);
      });
    return binaries.take(max).toList();
  }

  static Future<GeneratedSignature> build({
    required Directory folder,
    required String softwareName,
    required String vendor,
    required String version,
    List<String>? keyFiles,
    List<VulnerabilityDraft> vulnerabilities = const [],
  }) async {
    if (!await folder.exists()) {
      throw FileSystemException('Dossier introuvable', folder.path);
    }
    final structure = await Fingerprint.listStructure(folder);
    if (structure.isEmpty) {
      throw FileSystemException('Le dossier est vide', folder.path);
    }
    final keys = (keyFiles ?? suggestKeyFiles(structure))
        .map(Fingerprint.normalize)
        .where((k) => k.isNotEmpty)
        .toList();
    final hashes = <String, String>{};
    for (final key in keys) {
      if (!structure.contains(key)) {
        throw ArgumentError('Fichier clé absent de la structure : $key');
      }
      hashes[key] = await Fingerprint.sha256OfFile(
        File(p.joinAll([folder.path, ...key.split('/')])),
      );
    }
    return GeneratedSignature(
      softwareName: softwareName.trim(),
      vendor: vendor.trim(),
      version: version.trim(),
      structure: structure,
      fileHashes: hashes,
      structureHash: Fingerprint.structureHash(structure),
      vulnerabilities: vulnerabilities,
    );
  }
}
