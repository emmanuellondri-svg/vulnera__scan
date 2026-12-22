import 'package:material_ui/material_ui.dart';

import '../models/app_settings.dart';
import '../services/settings_store.dart';

class SettingsViewModel extends ChangeNotifier {
  SettingsViewModel(this._store);

  final SettingsStore _store;

  AppSettings _settings = AppSettings.defaults();
  AppSettings get settings => _settings;

  bool _loaded = false;
  bool get loaded => _loaded;

  Future<void> load() async {
    _settings = await _store.load();
    _loaded = true;
    notifyListeners();
  }

  Future<void> update(AppSettings settings) async {
    _settings = settings;
    notifyListeners();
    await _store.save(settings);
  }

  Future<void> rememberScanFolder(String path) =>
      update(_settings.copyWith(lastScanFolder: path));
}
