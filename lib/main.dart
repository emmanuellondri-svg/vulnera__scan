import 'package:material_ui/material_ui.dart';
import 'package:provider/provider.dart';

import 'repositories/signature_repository.dart';
import 'services/detection_engine.dart';
import 'services/folder_scanner_service.dart';
import 'services/local_signature_store.dart';
import 'services/remote_signature_service.dart';
import 'services/report_exporter.dart';
import 'services/settings_store.dart';
import 'viewmodels/generator_viewmodel.dart';
import 'viewmodels/scan_viewmodel.dart';
import 'viewmodels/settings_viewmodel.dart';
import 'viewmodels/signatures_viewmodel.dart';
import 'views/home_shell.dart';

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();

  // ---- Couche données (Model / services) ----
  final repository = SignatureRepository(
    remote: RemoteSignatureService(),
    local: LocalSignatureStore(),
  );

  // ---- ViewModels ----
  final settingsVm = SettingsViewModel(SettingsStore());
  await settingsVm.load();
  final signaturesVm = SignaturesViewModel(repository, settingsVm);
  final scanVm = ScanViewModel(
    repository: repository,
    settings: settingsVm,
    scanner: FolderScannerService(),
    engine: DetectionEngine(),
    exporter: ReportExporter(),
  );

  runApp(
    MultiProvider(
      providers: [
        ChangeNotifierProvider.value(value: settingsVm),
        ChangeNotifierProvider.value(value: signaturesVm),
        ChangeNotifierProvider.value(value: scanVm),
        ChangeNotifierProvider(create: (_) => GeneratorViewModel()),
      ],
      child: const VulneraScanApp(),
    ),
  );

  // Chargement de la base locale + vérification des mises à jour.
  await signaturesVm.init();
}

class VulneraScanApp extends StatelessWidget {
  const VulneraScanApp({super.key});

  @override
  Widget build(BuildContext context) {
    const seed = Color(0xFF1565C0);
    return MaterialApp(
      title: 'Vulnera Scan',
      debugShowCheckedModeBanner: false,
      theme: ThemeData(
        colorScheme: ColorScheme.fromSeed(seedColor: seed),
        cardTheme: const CardThemeData(margin: EdgeInsets.symmetric(vertical: 4)),
      ),
      darkTheme: ThemeData(
        colorScheme: ColorScheme.fromSeed(
          seedColor: seed,
          brightness: Brightness.dark,
        ),
        cardTheme: const CardThemeData(margin: EdgeInsets.symmetric(vertical: 4)),
      ),
      themeMode: ThemeMode.system,
      home: const HomeShell(),
    );
  }
}
