import 'package:material_ui/material_ui.dart';
import 'package:provider/provider.dart';

import '../viewmodels/signatures_viewmodel.dart';
import 'dashboard_view.dart';
import 'generator_view.dart';
import 'scan_view.dart';
import 'settings_view.dart';
import 'signatures_view.dart';

/// Structure principale : barre de navigation latérale + page courante.
class HomeShell extends StatefulWidget {
  const HomeShell({super.key});

  @override
  State<HomeShell> createState() => _HomeShellState();
}

class _HomeShellState extends State<HomeShell> {
  int _index = 0;

  void _go(int i) => setState(() => _index = i);

  @override
  Widget build(BuildContext context) {
    final updateAvailable = context.select<SignaturesViewModel, bool>(
      (vm) => vm.updateAvailable == true,
    );
    final pages = [
      DashboardView(onNavigate: _go),
      const ScanView(),
      const SignaturesView(),
      const GeneratorView(),
      const SettingsView(),
    ];
    return Scaffold(
      body: Row(
        children: [
          NavigationRail(
            selectedIndex: _index,
            onDestinationSelected: _go,
            labelType: NavigationRailLabelType.all,
            leading: Padding(
              padding: const EdgeInsets.symmetric(vertical: 16),
              child: Column(
                children: [
                  Icon(
                    Icons.shield,
                    size: 40,
                    color: Theme.of(context).colorScheme.primary,
                  ),
                  const SizedBox(height: 4),
                  const Text(
                    'Vulnera\nScan',
                    textAlign: TextAlign.center,
                    style: TextStyle(fontWeight: FontWeight.bold),
                  ),
                ],
              ),
            ),
            destinations: [
              const NavigationRailDestination(
                icon: Icon(Icons.dashboard_outlined),
                selectedIcon: Icon(Icons.dashboard),
                label: Text('Tableau de bord'),
              ),
              const NavigationRailDestination(
                icon: Icon(Icons.radar_outlined),
                selectedIcon: Icon(Icons.radar),
                label: Text('Scanner'),
              ),
              NavigationRailDestination(
                icon: Badge(
                  isLabelVisible: updateAvailable,
                  child: const Icon(Icons.storage_outlined),
                ),
                selectedIcon: const Icon(Icons.storage),
                label: const Text('Signatures'),
              ),
              const NavigationRailDestination(
                icon: Icon(Icons.fingerprint_outlined),
                selectedIcon: Icon(Icons.fingerprint),
                label: Text('Générateur'),
              ),
              const NavigationRailDestination(
                icon: Icon(Icons.settings_outlined),
                selectedIcon: Icon(Icons.settings),
                label: Text('Paramètres'),
              ),
            ],
          ),
          const VerticalDivider(width: 1),
          Expanded(
            child: Padding(
              padding: const EdgeInsets.all(24),
              child: IndexedStack(index: _index, children: pages),
            ),
          ),
        ],
      ),
    );
  }
}
