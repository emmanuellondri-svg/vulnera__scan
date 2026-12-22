import 'package:material_ui/material_ui.dart';

import '../models/software_signature.dart';
import '../models/sync_result.dart';
import '../repositories/signature_repository.dart';
import 'settings_viewmodel.dart';

enum SyncState { idle, checking, syncing, success, error }

/// Gère la base de signatures locale et sa mise à jour depuis Supabase.
class SignaturesViewModel extends ChangeNotifier {
  SignaturesViewModel(this._repository, this._settings);

  final SignatureRepository _repository;
  final SettingsViewModel _settings;

  SyncState _state = SyncState.idle;
  SyncState get state => _state;
  bool get busy => _state == SyncState.checking || _state == SyncState.syncing;

  String? _message;
  String? get message => _message;

  bool? _updateAvailable;
  bool? get updateAvailable => _updateAvailable;

  SyncResult? _lastResult;
  SyncResult? get lastResult => _lastResult;

  String _filter = '';
  String get filter => _filter;

  String? _location;
  String? get location => _location;

  List<SoftwareSignature> get all => _repository.signatures;
  DateTime? get syncedAt => _repository.localDb.syncedAt;
  int get count => all.length;
  int get vulnerableCount => all.where((s) => s.isVulnerable).length;

  List<SoftwareSignature> get filtered {
    final q = _filter.trim().toLowerCase();
    final list = q.isEmpty
        ? List.of(all)
        : all.where((s) {
            return s.displayName.toLowerCase().contains(q) ||
                s.vendor.toLowerCase().contains(q) ||
                s.vulnerabilities.any(
                  (v) => v.cveId.toLowerCase().contains(q),
                );
          }).toList();
    list.sort((a, b) => a.displayName.compareTo(b.displayName));
    return list;
  }

  void setFilter(String value) {
    _filter = value;
    notifyListeners();
  }

  Future<void> init() async {
    await _repository.loadLocal();
    _location = await _repository.localDbLocation();
    notifyListeners();
    if (_settings.settings.checkUpdatesOnStartup &&
        _settings.settings.isSupabaseConfigured) {
      await checkForUpdates(silent: true);
    }
  }

  Future<void> checkForUpdates({bool silent = false}) async {
    final s = _settings.settings;
    if (!s.isSupabaseConfigured) {
      if (!silent) _fail('Supabase n\'est pas configuré (voir Paramètres).');
      return;
    }
    _state = SyncState.checking;
    _message = silent ? null : 'Vérification des mises à jour…';
    notifyListeners();
    try {
      _updateAvailable = await _repository.isUpdateAvailable(
        s.supabaseUrl,
        s.supabaseAnonKey,
      );
      _state = SyncState.idle;
      _message = _updateAvailable!
          ? 'Une mise à jour de la base de signatures est disponible.'
          : 'La base de signatures locale est à jour.';
    } catch (e) {
      _updateAvailable = null;
      if (silent) {
        _state = SyncState.idle;
        _message = 'Hors ligne : utilisation de la copie locale.';
      } else {
        _fail('Impossible de joindre Supabase : $e');
        return;
      }
    }
    notifyListeners();
  }

  Future<void> synchronize({bool force = false}) async {
    final s = _settings.settings;
    if (!s.isSupabaseConfigured) {
      _fail('Supabase n\'est pas configuré (voir Paramètres).');
      return;
    }
    _state = SyncState.syncing;
    _message = 'Téléchargement des signatures…';
    notifyListeners();
    try {
      _lastResult = await _repository.synchronize(
        s.supabaseUrl,
        s.supabaseAnonKey,
        force: force,
      );
      _updateAvailable = false;
      _state = SyncState.success;
      _message = _lastResult!.summary;
    } catch (e) {
      _fail('Échec de la mise à jour : $e');
      return;
    }
    notifyListeners();
  }

  void _fail(String msg) {
    _state = SyncState.error;
    _message = msg;
    notifyListeners();
  }
}
