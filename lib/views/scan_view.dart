import 'package:material_ui/material_ui.dart';
import 'package:provider/provider.dart';

import '../models/scan_report.dart';
import '../viewmodels/scan_viewmodel.dart';
import 'widgets/common.dart';

class ScanView extends StatelessWidget {
  const ScanView({super.key});

  @override
  Widget build(BuildContext context) {
    final vm = context.watch<ScanViewModel>();
    final report = vm.report;

    Future<void> export(bool csv) async {
      final messenger = ScaffoldMessenger.of(context);
      try {
        final msg = await vm.export(csv: csv);
        if (msg != null) {
          messenger.showSnackBar(SnackBar(content: Text(msg)));
        }
      } catch (e) {
        messenger.showSnackBar(SnackBar(content: Text('Échec de l\'export : $e')));
      }
    }

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        PageHeader(
          title: 'Scanner',
          subtitle:
              'Analyse un dossier (ex. C:\\Program Files) et compare chaque '
              'sous-dossier aux ${vm.signatureCount} signatures locales',
          actions: [
            if (report != null && !vm.scanning) ...[
              OutlinedButton.icon(
                onPressed: () => export(false),
                icon: const Icon(Icons.description_outlined),
                label: const Text('Rapport TXT'),
              ),
              OutlinedButton.icon(
                onPressed: () => export(true),
                icon: const Icon(Icons.table_chart_outlined),
                label: const Text('Export CSV'),
              ),
            ],
          ],
        ),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Row(
              children: [
                const Icon(Icons.folder_open),
                const SizedBox(width: 12),
                Expanded(
                  child: Text(
                    vm.folder ?? 'Aucun dossier sélectionné',
                    style: Theme.of(context).textTheme.titleMedium,
                    overflow: TextOverflow.ellipsis,
                  ),
                ),
                const SizedBox(width: 12),
                OutlinedButton(
                  onPressed: vm.scanning ? null : vm.pickFolder,
                  child: const Text('Parcourir…'),
                ),
                const SizedBox(width: 8),
                if (vm.scanning)
                  FilledButton.tonalIcon(
                    onPressed: vm.cancel,
                    icon: const Icon(Icons.stop),
                    label: const Text('Annuler'),
                  )
                else
                  FilledButton.icon(
                    onPressed: vm.folder == null ? null : vm.startScan,
                    icon: const Icon(Icons.play_arrow),
                    label: const Text('Lancer le scan'),
                  ),
              ],
            ),
          ),
        ),
        const SizedBox(height: 12),
        if (vm.scanning && vm.progress != null) _ProgressCard(vm.progress!),
        if (vm.state == ScanState.cancelled)
          const MessageBanner(message: 'Scan annulé.'),
        if (vm.error != null) MessageBanner(message: vm.error!, isError: true),
        if (report != null && !vm.scanning) ...[
          _SummaryCard(report),
          const SizedBox(height: 8),
          Row(
            children: [
              SegmentedButton<ResultFilter>(
                segments: [
                  ButtonSegment(
                    value: ResultFilter.all,
                    label: Text('Tous (${report.detections.length})'),
                  ),
                  ButtonSegment(
                    value: ResultFilter.vulnerable,
                    label: Text('Vulnérables (${report.vulnerable.length})'),
                    icon: const Icon(Icons.gpp_bad),
                  ),
                  ButtonSegment(
                    value: ResultFilter.safe,
                    label: Text(
                      'Sains (${report.detections.length - report.vulnerable.length})',
                    ),
                    icon: const Icon(Icons.verified_user),
                  ),
                ],
                selected: {vm.filter},
                onSelectionChanged: (s) => vm.setFilter(s.first),
              ),
            ],
          ),
          const SizedBox(height: 8),
          Expanded(
            child: ListView(
              children: [
                if (vm.visibleResults.isEmpty)
                  const Padding(
                    padding: EdgeInsets.all(24),
                    child: Center(child: Text('Aucun logiciel dans cette catégorie.')),
                  ),
                for (final d in vm.visibleResults) _DetectionTile(d),
                if (report.unknownFolders.isNotEmpty) ...[
                  const SizedBox(height: 12),
                  Card(
                    child: ExpansionTile(
                      leading: const Icon(Icons.help_outline),
                      title: Text(
                        '${report.unknownFolders.length} dossier(s) non identifié(s)',
                      ),
                      subtitle: const Text(
                        'Aucune signature ne correspond : logiciel inconnu '
                        'de la base.',
                      ),
                      children: [
                        for (final f in report.unknownFolders)
                          ListTile(dense: true, title: Text(f)),
                      ],
                    ),
                  ),
                ],
                if (report.errors.isNotEmpty)
                  Card(
                    child: ExpansionTile(
                      leading: const Icon(Icons.lock_outline),
                      title: Text(
                        '${report.errors.length} dossier(s) inaccessible(s)',
                      ),
                      children: [
                        for (final e in report.errors)
                          ListTile(dense: true, title: Text(e)),
                      ],
                    ),
                  ),
              ],
            ),
          ),
        ] else if (!vm.scanning)
          const Expanded(
            child: Center(
              child: Column(
                mainAxisSize: MainAxisSize.min,
                children: [
                  Icon(Icons.radar, size: 96, color: Colors.grey),
                  SizedBox(height: 12),
                  Text('Choisissez un dossier puis lancez le scan.'),
                ],
              ),
            ),
          ),
      ],
    );
  }
}

class _ProgressCard extends StatelessWidget {
  const _ProgressCard(this.p);

  final ScanProgress p;

  @override
  Widget build(BuildContext context) {
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text('${p.phase}…', style: Theme.of(context).textTheme.titleMedium),
            const SizedBox(height: 8),
            const LinearProgressIndicator(),
            const SizedBox(height: 8),
            Text(
              '${p.filesScanned} fichiers · ${p.directoriesScanned} dossiers',
            ),
            if (p.currentPath.isNotEmpty)
              Text(
                p.currentPath,
                style: Theme.of(context).textTheme.bodySmall,
                overflow: TextOverflow.ellipsis,
              ),
          ],
        ),
      ),
    );
  }
}

class _SummaryCard extends StatelessWidget {
  const _SummaryCard(this.r);

  final ScanReport r;

  @override
  Widget build(BuildContext context) {
    final vulnerable = r.vulnerable.isNotEmpty;
    final c = vulnerable ? Colors.red : Colors.green;
    return Card(
      color: c.withValues(alpha: 0.08),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Row(
          children: [
            Icon(
              vulnerable ? Icons.gpp_bad : Icons.verified_user,
              size: 48,
              color: c,
            ),
            const SizedBox(width: 16),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    vulnerable
                        ? '${r.vulnerable.length} logiciel(s) vulnérable(s) – '
                              '${r.vulnerabilityCount} faille(s)'
                        : 'Aucun logiciel vulnérable détecté',
                    style: Theme.of(context).textTheme.titleLarge?.copyWith(
                      fontWeight: FontWeight.bold,
                    ),
                  ),
                  Text(
                    '${r.detections.length} logiciel(s) identifié(s) · '
                    '${r.filesScanned} fichiers / ${r.directoriesScanned} '
                    'dossiers analysés en ${r.duration.inMilliseconds} ms',
                  ),
                ],
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class _DetectionTile extends StatelessWidget {
  const _DetectionTile(this.d);

  final DetectionResult d;

  @override
  Widget build(BuildContext context) {
    final s = d.signature;
    final theme = Theme.of(context);
    return Card(
      child: ExpansionTile(
        leading: Icon(
          d.isVulnerable ? Icons.warning_amber : Icons.check_circle,
          color: d.isVulnerable ? severityColor(s.maxSeverity!) : Colors.green,
          size: 32,
        ),
        title: Row(
          children: [
            Flexible(
              child: Text(
                s.displayName,
                style: const TextStyle(fontWeight: FontWeight.bold),
              ),
            ),
            const SizedBox(width: 8),
            StatusBadge(vulnerable: d.isVulnerable),
            if (d.isVulnerable) ...[
              const SizedBox(width: 6),
              SeverityChip(s.maxSeverity!),
            ],
          ],
        ),
        subtitle: Text(
          '${d.installPath}\n'
          '${s.vendor} · correspondance ${(d.score * 100).round()}% '
          '(${d.matchedEntries}/${s.structure.length})'
          '${d.hashVerified ? ' · empreintes SHA-256 vérifiées' : ''}',
        ),
        childrenPadding: const EdgeInsets.fromLTRB(16, 0, 16, 16),
        expandedCrossAxisAlignment: CrossAxisAlignment.start,
        children: [
          if (d.vulnerabilities.isEmpty)
            const Text('Aucune faille connue pour cette version.'),
          for (final v in d.vulnerabilities)
            Container(
              margin: const EdgeInsets.only(top: 8),
              padding: const EdgeInsets.all(12),
              decoration: BoxDecoration(
                border: Border(
                  left: BorderSide(color: severityColor(v.severity), width: 4),
                ),
                color: theme.colorScheme.surfaceContainerHighest.withValues(
                  alpha: 0.5,
                ),
              ),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Row(
                    children: [
                      SelectableText(
                        v.cveId,
                        style: const TextStyle(fontWeight: FontWeight.bold),
                      ),
                      const SizedBox(width: 8),
                      SeverityChip(v.severity, cvss: v.cvss),
                    ],
                  ),
                  const SizedBox(height: 4),
                  Text(v.title, style: theme.textTheme.titleSmall),
                  if (v.description.isNotEmpty) Text(v.description),
                  const SizedBox(height: 4),
                  Text(
                    'Correction : mettre à jour vers '
                    '${v.fixedVersion ?? 'la dernière version'}',
                    style: const TextStyle(fontStyle: FontStyle.italic),
                  ),
                  if (v.referenceUrl != null)
                    SelectableText(
                      v.referenceUrl!,
                      style: theme.textTheme.bodySmall,
                    ),
                ],
              ),
            ),
          if (d.missingEntries.isNotEmpty) ...[
            const SizedBox(height: 8),
            Text(
              'Éléments absents (${d.missingEntries.length}) : '
              '${d.missingEntries.take(10).join(', ')}'
              '${d.missingEntries.length > 10 ? '…' : ''}',
              style: theme.textTheme.bodySmall,
            ),
          ],
        ],
      ),
    );
  }
}
