import 'package:material_ui/material_ui.dart';
import 'package:provider/provider.dart';

import '../viewmodels/settings_viewmodel.dart';
import '../viewmodels/signatures_viewmodel.dart';
import 'widgets/common.dart';

class SettingsView extends StatefulWidget {
  const SettingsView({super.key});

  @override
  State<SettingsView> createState() => _SettingsViewState();
}

class _SettingsViewState extends State<SettingsView> {
  final _url = TextEditingController();
  final _key = TextEditingController();
  bool _initialized = false;
  bool _obscure = true;

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    final vm = context.read<SettingsViewModel>();
    if (!_initialized && vm.loaded) {
      _url.text = vm.settings.supabaseUrl;
      _key.text = vm.settings.supabaseAnonKey;
      _initialized = true;
    }
  }

  @override
  void dispose() {
    _url.dispose();
    _key.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final vm = context.watch<SettingsViewModel>();
    final s = vm.settings;

    return ListView(
      children: [
        const PageHeader(
          title: 'Paramètres',
          subtitle: 'Connexion à Supabase et réglages de la détection',
        ),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  'Base de signatures en ligne (Supabase)',
                  style: Theme.of(context).textTheme.titleMedium,
                ),
                const SizedBox(height: 12),
                TextField(
                  controller: _url,
                  decoration: const InputDecoration(
                    labelText: 'URL du projet',
                    hintText: 'https://xxxxxxxx.supabase.co',
                    border: OutlineInputBorder(),
                  ),
                ),
                const SizedBox(height: 12),
                TextField(
                  controller: _key,
                  obscureText: _obscure,
                  decoration: InputDecoration(
                    labelText: 'Clé publique (anon / publishable)',
                    border: const OutlineInputBorder(),
                    suffixIcon: IconButton(
                      icon: Icon(
                        _obscure ? Icons.visibility : Icons.visibility_off,
                      ),
                      onPressed: () => setState(() => _obscure = !_obscure),
                    ),
                  ),
                ),
                const SizedBox(height: 12),
                FilledButton.icon(
                  onPressed: () async {
                    final messenger = ScaffoldMessenger.of(context);
                    final sigVm = context.read<SignaturesViewModel>();
                    await vm.update(
                      s.copyWith(
                        supabaseUrl: _url.text.trim(),
                        supabaseAnonKey: _key.text.trim(),
                      ),
                    );
                    messenger.showSnackBar(
                      const SnackBar(content: Text('Paramètres enregistrés')),
                    );
                    await sigVm.checkForUpdates();
                  },
                  icon: const Icon(Icons.save),
                  label: const Text('Enregistrer et tester la connexion'),
                ),
              ],
            ),
          ),
        ),
        const SizedBox(height: 12),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  'Détection',
                  style: Theme.of(context).textTheme.titleMedium,
                ),
                const SizedBox(height: 8),
                Text(
                  'Seuil de correspondance : ${(s.matchThreshold * 100).round()} %',
                ),
                Slider(
                  value: s.matchThreshold,
                  min: 0.5,
                  max: 1.0,
                  divisions: 10,
                  label: '${(s.matchThreshold * 100).round()} %',
                  onChanged: (v) => vm.update(s.copyWith(matchThreshold: v)),
                ),
                const Text(
                  'Proportion minimale des fichiers et dossiers de la signature '
                  'qui doivent être présents. Une valeur inférieure à 100 % '
                  'tolère les fichiers supprimés ou optionnels (langues, '
                  'plugins…). Les empreintes SHA-256 des fichiers clés '
                  'doivent toujours correspondre.',
                ),
                const SizedBox(height: 8),
                SwitchListTile(
                  contentPadding: EdgeInsets.zero,
                  title: const Text(
                    'Vérifier les mises à jour des signatures au démarrage',
                  ),
                  value: s.checkUpdatesOnStartup,
                  onChanged: (v) =>
                      vm.update(s.copyWith(checkUpdatesOnStartup: v)),
                ),
              ],
            ),
          ),
        ),
      ],
    );
  }
}
