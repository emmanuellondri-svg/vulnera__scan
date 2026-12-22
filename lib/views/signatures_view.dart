import 'package:intl/intl.dart';
import 'package:material_ui/material_ui.dart';
import 'package:provider/provider.dart';

import '../models/software_signature.dart';
import '../viewmodels/signatures_viewmodel.dart';
import 'widgets/common.dart';

class SignaturesView extends StatelessWidget {
  const SignaturesView({super.key});

  @override
  Widget build(BuildContext context) {
    final vm = context.watch<SignaturesViewModel>();
    final fmt = DateFormat('dd/MM/yyyy HH:mm:ss');
    final list = vm.filtered;

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        PageHeader(
          title: 'Base de signatures',
          subtitle: vm.syncedAt == null
              ? 'Copie locale jamais synchronisée'
              : '${vm.count} signatures · dernière synchronisation le '
                    '${fmt.format(vm.syncedAt!.toLocal())}',
          actions: [
            OutlinedButton.icon(
              onPressed: vm.busy ? null : () => vm.checkForUpdates(),
              icon: const Icon(Icons.cloud_sync_outlined),
              label: const Text('Vérifier'),
            ),
            OutlinedButton.icon(
              onPressed: vm.busy ? null : () => vm.synchronize(force: true),
              icon: const Icon(Icons.cloud_download_outlined),
              label: const Text('Tout retélécharger'),
            ),
            FilledButton.icon(
              onPressed: vm.busy ? null : () => vm.synchronize(),
              icon: vm.busy
                  ? const SizedBox(
                      width: 16,
                      height: 16,
                      child: CircularProgressIndicator(strokeWidth: 2),
                    )
                  : const Icon(Icons.sync),
              label: const Text('Mettre à jour'),
            ),
          ],
        ),
        if (vm.message != null)
          MessageBanner(
            message: vm.message!,
            isError: vm.state == SyncState.error,
            isSuccess: vm.state == SyncState.success,
          ),
        TextField(
          decoration: const InputDecoration(
            prefixIcon: Icon(Icons.search),
            hintText: 'Rechercher un logiciel, un éditeur ou un identifiant CVE…',
            border: OutlineInputBorder(),
          ),
          onChanged: vm.setFilter,
        ),
        const SizedBox(height: 12),
        Expanded(
          child: list.isEmpty
              ? const Center(child: Text('Aucune signature.'))
              : ListView.builder(
                  itemCount: list.length,
                  itemBuilder: (_, i) => _SignatureTile(list[i]),
                ),
        ),
        if (vm.location != null)
          Padding(
            padding: const EdgeInsets.only(top: 8),
            child: SelectableText(
              'Copie locale : ${vm.location}',
              style: Theme.of(context).textTheme.bodySmall,
            ),
          ),
      ],
    );
  }
}

class _SignatureTile extends StatelessWidget {
  const _SignatureTile(this.s);

  final SoftwareSignature s;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Card(
      child: ExpansionTile(
        leading: CircleAvatar(
          backgroundColor: s.isVulnerable
              ? severityColor(s.maxSeverity!).withValues(alpha: 0.15)
              : Colors.green.withValues(alpha: 0.15),
          child: Icon(
            s.isVulnerable ? Icons.bug_report : Icons.verified_user,
            color: s.isVulnerable ? severityColor(s.maxSeverity!) : Colors.green,
          ),
        ),
        title: Text(
          s.displayName,
          style: const TextStyle(fontWeight: FontWeight.bold),
        ),
        subtitle: Text(
          '${s.vendor} · ${s.fileCount} fichiers / ${s.structure.length} '
          'éléments · ${s.fileHashes.length} empreinte(s) · '
          '${s.vulnerabilities.length} faille(s)',
        ),
        trailing: s.isVulnerable ? SeverityChip(s.maxSeverity!) : null,
        childrenPadding: const EdgeInsets.fromLTRB(16, 0, 16, 16),
        expandedCrossAxisAlignment: CrossAxisAlignment.start,
        children: [
          for (final v in s.vulnerabilities)
            ListTile(
              dense: true,
              leading: SeverityChip(v.severity, cvss: v.cvss),
              title: Text('${v.cveId} – ${v.title}'),
              subtitle: Text('Corrigé en ${v.fixedVersion ?? '?'}'),
            ),
          const SizedBox(height: 8),
          Text('Fichiers clés (SHA-256)', style: theme.textTheme.titleSmall),
          for (final h in s.fileHashes.entries)
            SelectableText(
              '${h.key}  ${h.value}',
              style: const TextStyle(fontFamily: 'Consolas', fontSize: 12),
            ),
          const SizedBox(height: 8),
          Text('Structure attendue', style: theme.textTheme.titleSmall),
          Container(
            constraints: const BoxConstraints(maxHeight: 200),
            width: double.infinity,
            padding: const EdgeInsets.all(8),
            color: theme.colorScheme.surfaceContainerHighest.withValues(
              alpha: 0.5,
            ),
            child: SingleChildScrollView(
              child: SelectableText(
                s.structure.join('\n'),
                style: const TextStyle(fontFamily: 'Consolas', fontSize: 12),
              ),
            ),
          ),
        ],
      ),
    );
  }
}
