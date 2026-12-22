import 'dart:io';

import 'package:file_picker/file_picker.dart';
import 'package:material_ui/material_ui.dart';

import '../core/fingerprint.dart';
import '../core/signature_builder.dart';

/// Génère une signature (SQL / JSON) à partir d'un dossier de référence.
/// Le SQL produit est à coller dans le « SQL Editor » de Supabase.
class GeneratorViewModel extends ChangeNotifier {
  String? folder;
  String softwareName = '';
  String vendor = '';
  String version = '';
  String keyFiles = '';

  // Faille optionnelle à associer à la signature.
  String cveId = '';
  String cveTitle = '';
  String severity = 'HIGH';
  String cvss = '';
  String fixedVersion = '';

  bool _busy = false;
  bool get busy => _busy;

  String? _error;
  String? get error => _error;

  GeneratedSignature? _result;
  GeneratedSignature? get result => _result;

  Future<void> pickFolder() async {
    final uri = await FilePicker.pickDirectory(
      dialogTitle: 'Dossier d\'installation de référence',
    );
    if (uri == null) return;
    folder = uri.toFilePath();
    _result = null;
    _error = null;
    // Proposition automatique des fichiers clés.
    try {
      final structure = await Fingerprint.listStructure(Directory(folder!));
      keyFiles = SignatureBuilder.suggestKeyFiles(structure).join(', ');
    } on FileSystemException {
      keyFiles = '';
    }
    notifyListeners();
  }

  void touch() => notifyListeners();

  Future<void> generate() async {
    if (folder == null) {
      _error = 'Choisissez un dossier de référence.';
      notifyListeners();
      return;
    }
    if (softwareName.trim().isEmpty || version.trim().isEmpty) {
      _error = 'Le nom du logiciel et la version sont obligatoires.';
      notifyListeners();
      return;
    }
    _busy = true;
    _error = null;
    notifyListeners();
    try {
      final vulns = <VulnerabilityDraft>[
        if (cveId.trim().isNotEmpty)
          VulnerabilityDraft(
            cveId: cveId.trim().toUpperCase(),
            title: cveTitle.trim().isEmpty ? cveId.trim() : cveTitle.trim(),
            severity: severity,
            cvss: double.tryParse(cvss.replaceAll(',', '.')),
            fixedVersion: fixedVersion.trim(),
            referenceUrl:
                'https://nvd.nist.gov/vuln/detail/${cveId.trim().toUpperCase()}',
          ),
      ];
      _result = await SignatureBuilder.build(
        folder: Directory(folder!),
        softwareName: softwareName,
        vendor: vendor.trim().isEmpty ? 'Inconnu' : vendor,
        version: version,
        keyFiles: keyFiles
            .split(RegExp(r'[,;\n]'))
            .map((e) => e.trim())
            .where((e) => e.isNotEmpty)
            .toList(),
        vulnerabilities: vulns,
      );
    } catch (e) {
      _result = null;
      _error = '$e';
    }
    _busy = false;
    notifyListeners();
  }
}
