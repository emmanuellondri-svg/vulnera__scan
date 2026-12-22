import 'vulnerability.dart';

/// Signature d'une version précise d'un logiciel.
///
/// - [structure] : chemins relatifs normalisés attendus dans le dossier
///   d'installation (les dossiers se terminent par `/`).
/// - [fileHashes] : SHA-256 de quelques fichiers clés, permettant de
///   distinguer deux versions ayant la même structure.
class SoftwareSignature {
  const SoftwareSignature({
    required this.id,
    required this.softwareName,
    required this.vendor,
    required this.version,
    required this.structure,
    required this.fileHashes,
    required this.structureHash,
    required this.updatedAt,
    required this.vulnerabilities,
  });

  final String id;
  final String softwareName;
  final String vendor;
  final String version;
  final List<String> structure;
  final Map<String, String> fileHashes;
  final String structureHash;
  final DateTime updatedAt;
  final List<Vulnerability> vulnerabilities;

  String get displayName => '$softwareName $version';
  bool get isVulnerable => vulnerabilities.isNotEmpty;
  int get fileCount => structure.where((s) => !s.endsWith('/')).length;

  Severity? get maxSeverity {
    if (vulnerabilities.isEmpty) return null;
    return vulnerabilities
        .map((v) => v.severity)
        .reduce((a, b) => a.index >= b.index ? a : b);
  }

  /// Construit l'objet depuis une ligne de la vue Supabase `signature_catalog`
  /// ou depuis la copie locale (même format).
  factory SoftwareSignature.fromJson(Map<String, dynamic> json) {
    final vulns = (json['vulnerabilities'] as List? ?? const [])
        .map((v) => Vulnerability.fromJson(Map<String, dynamic>.from(v as Map)))
        .toList();
    final hashes = Map<String, dynamic>.from(
      (json['file_hashes'] as Map?) ?? const {},
    ).map((k, v) => MapEntry(k, v.toString()));
    return SoftwareSignature(
      id: json['signature_id'].toString(),
      softwareName: (json['software_name'] ?? '') as String,
      vendor: (json['vendor'] ?? '') as String,
      version: (json['version'] ?? '') as String,
      structure: (json['structure'] as List? ?? const [])
          .map((e) => e.toString())
          .toList(),
      fileHashes: hashes,
      structureHash: (json['structure_hash'] ?? '') as String,
      updatedAt:
          DateTime.tryParse(json['updated_at']?.toString() ?? '')?.toUtc() ??
          DateTime.fromMillisecondsSinceEpoch(0, isUtc: true),
      vulnerabilities: vulns,
    );
  }

  Map<String, dynamic> toJson() => {
    'signature_id': id,
    'software_name': softwareName,
    'vendor': vendor,
    'version': version,
    'structure': structure,
    'file_hashes': fileHashes,
    'structure_hash': structureHash,
    'updated_at': updatedAt.toIso8601String(),
    'vulnerabilities': vulnerabilities.map((v) => v.toJson()).toList(),
  };
}
