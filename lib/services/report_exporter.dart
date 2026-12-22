import 'dart:convert';

import 'package:intl/intl.dart';

import '../models/scan_report.dart';
import '../models/vulnerability.dart';

/// Convertit un [ScanReport] en fichiers exportables.
class ReportExporter {
  static final _date = DateFormat('dd/MM/yyyy HH:mm:ss');

  /// CSV (séparateur `;` pour une ouverture directe dans Excel en français).
  String toCsv(ScanReport report) {
    final b = StringBuffer()
      ..writeln(
        'Logiciel;Version;Éditeur;Dossier;Score;Empreinte vérifiée;'
        'CVE;Gravité;CVSS;Titre;Version corrigée',
      );
    for (final d in report.detections) {
      final s = d.signature;
      final base = [
        s.softwareName,
        s.version,
        s.vendor,
        d.installPath,
        '${(d.score * 100).round()}%',
        d.hashVerified ? 'oui' : 'non',
      ];
      if (d.vulnerabilities.isEmpty) {
        b.writeln([...base, '', 'Aucune faille connue', '', '', ''].map(_csv).join(';'));
      }
      for (final v in d.vulnerabilities) {
        b.writeln(
          [
            ...base,
            v.cveId,
            v.severity.label,
            v.cvss?.toStringAsFixed(1) ?? '',
            v.title,
            v.fixedVersion ?? '',
          ].map(_csv).join(';'),
        );
      }
    }
    return b.toString();
  }

  /// Rapport texte lisible.
  String toText(ScanReport report) {
    final b = StringBuffer()
      ..writeln('==============================================')
      ..writeln(' VULNERA SCAN - RAPPORT DE SCAN')
      ..writeln('==============================================')
      ..writeln('Dossier analysé   : ${report.rootPath}')
      ..writeln('Date              : ${_date.format(report.startedAt)}')
      ..writeln('Durée             : ${report.duration.inMilliseconds} ms')
      ..writeln('Fichiers analysés : ${report.filesScanned}')
      ..writeln('Dossiers analysés : ${report.directoriesScanned}')
      ..writeln('Signatures        : ${report.signaturesUsed}')
      ..writeln('Logiciels détectés: ${report.detections.length}')
      ..writeln('Logiciels vulnérables : ${report.vulnerable.length}')
      ..writeln('Failles            : ${report.vulnerabilityCount}');
    for (final s in Severity.values.reversed) {
      b.writeln('   - ${s.label.padRight(9)}: ${report.countBySeverity(s)}');
    }
    b.writeln();
    for (final d in report.detections) {
      final s = d.signature;
      b
        ..writeln('----------------------------------------------')
        ..writeln('${s.displayName} (${s.vendor})')
        ..writeln('  Emplacement : ${d.installPath}')
        ..writeln(
          '  Correspondance : ${(d.score * 100).round()}% '
          '${d.hashVerified ? "(empreintes SHA-256 vérifiées)" : ""}',
        );
      if (d.vulnerabilities.isEmpty) {
        b.writeln('  Statut : SAIN - aucune faille connue');
      } else {
        b.writeln('  Statut : VULNÉRABLE');
        for (final v in d.vulnerabilities) {
          b
            ..writeln(
              '   * ${v.cveId} [${v.severity.label}'
              '${v.cvss != null ? " - CVSS ${v.cvss!.toStringAsFixed(1)}" : ""}]'
              ' ${v.title}',
            )
            ..writeln(
              '     Correction : mettre à jour vers '
              '${v.fixedVersion ?? "la dernière version"}',
            );
        }
      }
    }
    if (report.unknownFolders.isNotEmpty) {
      b
        ..writeln()
        ..writeln('Dossiers non identifiés :');
      for (final f in report.unknownFolders) {
        b.writeln('  - $f');
      }
    }
    return b.toString();
  }

  List<int> encode(String content) => utf8.encode('\uFEFF$content');

  static String _csv(String v) {
    if (v.contains(';') || v.contains('"') || v.contains('\n')) {
      return '"${v.replaceAll('"', '""')}"';
    }
    return v;
  }
}
