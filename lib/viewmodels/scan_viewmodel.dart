import 'dart:typed_data';

import 'package:file_picker/file_picker.dart';
import 'package:intl/intl.dart';
import 'package:material_ui/material_ui.dart';

import '../models/scan_report.dart';
import '../repositories/signature_repository.dart';
import '../services/detection_engine.dart';
import '../services/folder_scanner_service.dart';
import '../services/report_exporter.dart';
import 'settings_viewmodel.dart';

enum ScanState { idle, scanning, done, cancelled, error }

enum ResultFilter { all, vulnerable, safe }

/// Orchestration d'un scan : choix du dossier, indexation, détection, export.
class ScanViewModel extends ChangeNotifier {
  ScanViewModel({
    required this._repository,
    required this._settings,
    required this._scanner,
    required this._engine,
    required this._exporter,
  });

  final SignatureRepository _repository;
  final SettingsViewModel _settings;
  final FolderScannerService _scanner;
  final DetectionEngine _engine;
  final ReportExporter _exporter;

  String? _folder;
  String? get folder => _folder ?? _settings.settings.lastScanFolder;

  ScanState _state = ScanState.idle;
  ScanState get state => _state;
  bool get scanning => _state == ScanState.scanning;

  ScanProgress? _progress;
  ScanProgress? get progress => _progress;

  ScanReport? _report;
  ScanReport? get report => _report;

  /// Historique des scans de la session (le plus récent en premier).
  final List<ScanReport> history = [];

  String? _error;
  String? get error => _error;

  ResultFilter _filter = ResultFilter.all;
  ResultFilter get filter => _filter;

  bool _cancelRequested = false;

  int get signatureCount => _repository.signatures.length;

  List<DetectionResult> get visibleResults {
    final r = _report;
    if (r == null) return const [];
    return switch (_filter) {
      ResultFilter.all => r.detections,
      ResultFilter.vulnerable => r.vulnerable,
      ResultFilter.safe => r.detections.where((d) => !d.isVulnerable).toList(),
    };
  }

  void setFilter(ResultFilter f) {
    _filter = f;
    notifyListeners();
  }

  Future<void> pickFolder() async {
    final uri = await FilePicker.pickDirectory(
      dialogTitle: 'Choisir le dossier d\'installation à analyser',
      initialDirectory: folder,
    );
    if (uri != null) setFolder(uri.toFilePath());
  }

  void setFolder(String path) {
    _folder = path;
    _settings.rememberScanFolder(path);
    notifyListeners();
  }

  Future<void> startScan() async {
    final root = folder;
    if (root == null || scanning) return;
    final signatures = _repository.signatures;
    if (signatures.isEmpty) {
      _state = ScanState.error;
      _error =
          'La base de signatures locale est vide. Lancez une mise à jour '
          'depuis l\'onglet « Signatures ».';
      notifyListeners();
      return;
    }

    _state = ScanState.scanning;
    _error = null;
    _cancelRequested = false;
    _progress = const ScanProgress(
      phase: 'Démarrage',
      filesScanned: 0,
      directoriesScanned: 0,
    );
    notifyListeners();

    final started = DateTime.now();
    final sw = Stopwatch()..start();
    try {
      final index = await _scanner.buildIndex(
        root,
        isCancelled: () => _cancelRequested,
        onProgress: (p) {
          _progress = p;
          notifyListeners();
        },
      );
      if (_cancelRequested) {
        _state = ScanState.cancelled;
        notifyListeners();
        return;
      }
      _progress = ScanProgress(
        phase: 'Comparaison avec ${signatures.length} signatures',
        filesScanned: index.fileCount,
        directoriesScanned: index.directoryCount,
      );
      notifyListeners();

      final detections = await _engine.detect(
        index,
        signatures,
        threshold: _settings.settings.matchThreshold,
        isCancelled: () => _cancelRequested,
      );
      if (_cancelRequested) {
        _state = ScanState.cancelled;
        notifyListeners();
        return;
      }
      sw.stop();
      _report = ScanReport(
        rootPath: index.rootPath,
        startedAt: started,
        duration: sw.elapsed,
        filesScanned: index.fileCount,
        directoriesScanned: index.directoryCount,
        signaturesUsed: signatures.length,
        detections: detections,
        unknownFolders: _engine.unknownFolders(index, detections),
        errors: index.errors,
      );
      history.insert(0, _report!);
      _filter = ResultFilter.all;
      _state = ScanState.done;
    } catch (e) {
      _state = ScanState.error;
      _error = 'Erreur pendant le scan : $e';
    }
    notifyListeners();
  }

  void cancel() {
    _cancelRequested = true;
  }

  /// Exporte le rapport courant. Retourne un message à afficher.
  Future<String?> export({required bool csv}) async {
    final r = _report;
    if (r == null) return null;
    final stamp = DateFormat('yyyyMMdd_HHmmss').format(r.startedAt);
    final content = csv ? _exporter.toCsv(r) : _exporter.toText(r);
    final uri = await FilePicker.saveFile(
      dialogTitle: 'Enregistrer le rapport',
      fileName: 'rapport_vulnera_$stamp.${csv ? 'csv' : 'txt'}',
      bytes: Uint8List.fromList(_exporter.encode(content)),
      mimeType: csv ? 'text/csv' : 'text/plain',
    );
    if (uri == null) return null;
    return 'Rapport enregistré : ${uri.toFilePath()}';
  }
}
