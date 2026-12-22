import 'software_signature.dart';
import 'vulnerability.dart';

/// Un logiciel identifié pendant le scan.
class DetectionResult {
  const DetectionResult({
    required this.installPath,
    required this.relativePath,
    required this.signature,
    required this.score,
    required this.matchedEntries,
    required this.missingEntries,
    required this.hashVerified,
  });

  /// Chemin absolu du dossier d'installation détecté.
  final String installPath;

  /// Chemin relatif normalisé par rapport au dossier scanné ('' = racine).
  final String relativePath;
  final SoftwareSignature signature;

  /// Proportion des éléments de la signature retrouvés (0..1).
  final double score;
  final int matchedEntries;
  final List<String> missingEntries;

  /// Vrai si les fichiers clés ont été vérifiés par empreinte SHA-256.
  final bool hashVerified;

  bool get isVulnerable => signature.isVulnerable;
  List<Vulnerability> get vulnerabilities => signature.vulnerabilities;
}

/// Résultat complet d'un scan.
class ScanReport {
  const ScanReport({
    required this.rootPath,
    required this.startedAt,
    required this.duration,
    required this.filesScanned,
    required this.directoriesScanned,
    required this.signaturesUsed,
    required this.detections,
    required this.unknownFolders,
    required this.errors,
  });

  final String rootPath;
  final DateTime startedAt;
  final Duration duration;
  final int filesScanned;
  final int directoriesScanned;
  final int signaturesUsed;
  final List<DetectionResult> detections;

  /// Sous-dossiers de premier niveau qui ne correspondent à aucune signature.
  final List<String> unknownFolders;

  /// Dossiers inaccessibles (droits insuffisants, etc.).
  final List<String> errors;

  List<DetectionResult> get vulnerable =>
      detections.where((d) => d.isVulnerable).toList();

  int get vulnerabilityCount =>
      vulnerable.fold(0, (sum, d) => sum + d.vulnerabilities.length);

  int countBySeverity(Severity s) => vulnerable.fold(
    0,
    (sum, d) => sum + d.vulnerabilities.where((v) => v.severity == s).length,
  );
}

/// Progression transmise à l'interface pendant le scan.
class ScanProgress {
  const ScanProgress({
    required this.phase,
    required this.filesScanned,
    required this.directoriesScanned,
    this.currentPath = '',
  });

  final String phase;
  final int filesScanned;
  final int directoriesScanned;
  final String currentPath;
}
