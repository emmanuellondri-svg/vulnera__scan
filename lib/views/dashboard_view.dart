import 'package:intl/intl.dart';
import 'package:material_ui/material_ui.dart';
import 'package:provider/provider.dart';

import '../models/vulnerability.dart';
import '../viewmodels/scan_viewmodel.dart';
import '../viewmodels/signatures_viewmodel.dart';
import 'widgets/common.dart';

class DashboardView extends StatelessWidget {
  const DashboardView({super.key, required this.onNavigate});

  final void Function(int index) onNavigate;

  @override
  Widget build(BuildContext context) {
    final sigVm = context.watch<SignaturesViewModel>();
    final scanVm = context.watch<ScanViewModel>();
    final report = scanVm.report;
    final fmt = DateFormat('dd/MM/yyyy HH:mm');

    final updateText = switch (sigVm.updateAvailable) {
      true => 'Mise à jour disponible',
      false => 'À jour',
      null => 'Inconnu',
    };

    return ListView(
      children: [
        PageHeader(
          title: 'Tableau de bord',
          subtitle:
              'Détection des logiciels vulnérables par signature de dossier',
          actions: [
            OutlinedButton.icon(
              onPressed: sigVm.busy ? null : () => sigVm.synchronize(),
              icon: const Icon(Icons.sync),
              label: const Text('Mettre à jour les signatures'),
            ),
            FilledButton.icon(
              onPressed: () => onNavigate(1),
              icon: const Icon(Icons.radar),
              label: const Text('Nouveau scan'),
            ),
          ],
        ),
        if (sigVm.message != null)
          MessageBanner(
            message: sigVm.message!,
            isError: sigVm.state == SyncState.error,
            isSuccess: sigVm.state == SyncState.success,
          ),
        if (sigVm.count == 0)
          const MessageBanner(
            message:
                'Aucune signature en local. Configurez Supabase dans les '
                'Paramètres puis lancez une mise à jour.',
            isError: true,
          ),
        LayoutBuilder(
          builder: (context, c) {
            final cols = c.maxWidth > 1100
                ? 4
                : c.maxWidth > 700
                ? 2
                : 1;
            final w = (c.maxWidth - (cols - 1) * 12) / cols;
            final cards = [
              StatCard(
                icon: Icons.storage,
                label: 'Signatures locales',
                value: '${sigVm.count}',
                subtitle: '${sigVm.vulnerableCount} versions vulnérables',
              ),
              StatCard(
                icon: Icons.update,
                label: 'Base de signatures',
                value: updateText,
                color: sigVm.updateAvailable == true
                    ? Colors.orange
                    : Colors.teal,
                subtitle: sigVm.syncedAt == null
                    ? 'Jamais synchronisée'
                    : 'Dernière synchro : ${fmt.format(sigVm.syncedAt!.toLocal())}',
              ),
              StatCard(
                icon: Icons.apps,
                label: 'Logiciels détectés',
                value: report == null ? '—' : '${report.detections.length}',
                color: Colors.indigo,
                subtitle: report == null
                    ? 'Aucun scan'
                    : 'Dernier scan : ${fmt.format(report.startedAt)}',
              ),
              StatCard(
                icon: Icons.gpp_bad,
                label: 'Logiciels vulnérables',
                value: report == null ? '—' : '${report.vulnerable.length}',
                color: Colors.red,
                subtitle: report == null
                    ? ''
                    : '${report.vulnerabilityCount} faille(s) au total',
              ),
            ];
            return Wrap(
              spacing: 12,
              runSpacing: 12,
              children: [for (final card in cards) SizedBox(width: w, child: card)],
            );
          },
        ),
        const SizedBox(height: 16),
        if (report != null) ...[
          Card(
            child: Padding(
              padding: const EdgeInsets.all(16),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    'Répartition des failles (dernier scan)',
                    style: Theme.of(context).textTheme.titleMedium,
                  ),
                  const SizedBox(height: 12),
                  _SeverityBars(
                    counts: {
                      for (final s in Severity.values.reversed)
                        s: report.countBySeverity(s),
                    },
                  ),
                ],
              ),
            ),
          ),
          const SizedBox(height: 16),
        ],
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  'Historique des scans (session)',
                  style: Theme.of(context).textTheme.titleMedium,
                ),
                const SizedBox(height: 8),
                if (scanVm.history.isEmpty)
                  const Text('Aucun scan effectué pour le moment.'),
                for (final r in scanVm.history.take(10))
                  ListTile(
                    dense: true,
                    leading: Icon(
                      r.vulnerable.isEmpty ? Icons.verified_user : Icons.gpp_bad,
                      color: r.vulnerable.isEmpty ? Colors.green : Colors.red,
                    ),
                    title: Text(r.rootPath),
                    subtitle: Text(
                      '${fmt.format(r.startedAt)} · ${r.filesScanned} fichiers · '
                      '${r.detections.length} détecté(s) · '
                      '${r.vulnerable.length} vulnérable(s)',
                    ),
                  ),
              ],
            ),
          ),
        ),
      ],
    );
  }
}

class _SeverityBars extends StatelessWidget {
  const _SeverityBars({required this.counts});

  final Map<Severity, int> counts;

  @override
  Widget build(BuildContext context) {
    final max = counts.values.fold(0, (a, b) => a > b ? a : b);
    return Column(
      children: [
        for (final e in counts.entries)
          Padding(
            padding: const EdgeInsets.symmetric(vertical: 4),
            child: Row(
              children: [
                SizedBox(width: 90, child: Text(e.key.label)),
                Expanded(
                  child: ClipRRect(
                    borderRadius: BorderRadius.circular(4),
                    child: LinearProgressIndicator(
                      value: max == 0 ? 0 : e.value / max,
                      minHeight: 14,
                      color: severityColor(e.key),
                      backgroundColor: severityColor(
                        e.key,
                      ).withValues(alpha: 0.12),
                    ),
                  ),
                ),
                SizedBox(
                  width: 40,
                  child: Text('${e.value}', textAlign: TextAlign.right),
                ),
              ],
            ),
          ),
      ],
    );
  }
}
