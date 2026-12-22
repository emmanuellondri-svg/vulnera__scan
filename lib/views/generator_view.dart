import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';
import 'package:provider/provider.dart';

import '../viewmodels/generator_viewmodel.dart';
import 'widgets/common.dart';

class GeneratorView extends StatelessWidget {
  const GeneratorView({super.key});

  @override
  Widget build(BuildContext context) {
    final vm = context.watch<GeneratorViewModel>();
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        const PageHeader(
          title: 'Générateur de signatures',
          subtitle:
              'Calcule la signature d\'un dossier d\'installation de référence '
              'et produit le script SQL à exécuter dans Supabase',
        ),
        Expanded(
          child: Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              SizedBox(width: 420, child: _Form(vm)),
              const SizedBox(width: 16),
              Expanded(child: _Output(vm)),
            ],
          ),
        ),
      ],
    );
  }
}

class _Form extends StatelessWidget {
  const _Form(this.vm);

  final GeneratorViewModel vm;

  @override
  Widget build(BuildContext context) {
    Widget field(
      String label,
      String value,
      void Function(String) onChanged, {
      String? hint,
      int maxLines = 1,
    }) => Padding(
      padding: const EdgeInsets.only(bottom: 10),
      child: TextFormField(
        key: ValueKey('$label|${vm.folder}'),
        initialValue: value,
        maxLines: maxLines,
        decoration: InputDecoration(
          labelText: label,
          hintText: hint,
          border: const OutlineInputBorder(),
          isDense: true,
        ),
        onChanged: onChanged,
      ),
    );

    return Card(
      child: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          OutlinedButton.icon(
            onPressed: vm.pickFolder,
            icon: const Icon(Icons.folder_open),
            label: Text(vm.folder ?? 'Choisir le dossier de référence…'),
          ),
          const SizedBox(height: 16),
          field('Nom du logiciel *', vm.softwareName, (v) => vm.softwareName = v),
          field('Éditeur', vm.vendor, (v) => vm.vendor = v),
          field('Version *', vm.version, (v) => vm.version = v),
          field(
            'Fichiers clés à empreinter (SHA-256)',
            vm.keyFiles,
            (v) => vm.keyFiles = v,
            hint: 'chemins relatifs séparés par des virgules',
            maxLines: 2,
          ),
          const Divider(height: 24),
          Text(
            'Faille associée (optionnel)',
            style: Theme.of(context).textTheme.titleSmall,
          ),
          const SizedBox(height: 8),
          field('Identifiant CVE', vm.cveId, (v) => vm.cveId = v,
              hint: 'CVE-2025-0411'),
          field('Titre', vm.cveTitle, (v) => vm.cveTitle = v),
          Row(
            children: [
              Expanded(
                child: DropdownButtonFormField<String>(
                  initialValue: vm.severity,
                  isDense: true,
                  decoration: const InputDecoration(
                    labelText: 'Gravité',
                    border: OutlineInputBorder(),
                    isDense: true,
                  ),
                  items: const [
                    DropdownMenuItem(value: 'LOW', child: Text('Faible')),
                    DropdownMenuItem(value: 'MEDIUM', child: Text('Moyenne')),
                    DropdownMenuItem(value: 'HIGH', child: Text('Élevée')),
                    DropdownMenuItem(value: 'CRITICAL', child: Text('Critique')),
                  ],
                  onChanged: (v) => vm.severity = v ?? 'HIGH',
                ),
              ),
              const SizedBox(width: 8),
              Expanded(
                child: field('CVSS', vm.cvss, (v) => vm.cvss = v, hint: '7.8'),
              ),
            ],
          ),
          const SizedBox(height: 10),
          field('Version corrigée', vm.fixedVersion, (v) => vm.fixedVersion = v),
          const SizedBox(height: 8),
          FilledButton.icon(
            onPressed: vm.busy ? null : vm.generate,
            icon: const Icon(Icons.fingerprint),
            label: const Text('Générer la signature'),
          ),
          if (vm.error != null) ...[
            const SizedBox(height: 12),
            MessageBanner(message: vm.error!, isError: true),
          ],
        ],
      ),
    );
  }
}

class _Output extends StatelessWidget {
  const _Output(this.vm);

  final GeneratorViewModel vm;

  @override
  Widget build(BuildContext context) {
    final r = vm.result;
    if (r == null) {
      return const Card(
        child: Center(
          child: Padding(
            padding: EdgeInsets.all(24),
            child: Text(
              'La signature générée (SQL et JSON) s\'affichera ici.\n'
              'Copiez le SQL dans Supabase → SQL Editor → Run, puis mettez à '
              'jour la base locale depuis l\'onglet « Signatures ».',
              textAlign: TextAlign.center,
            ),
          ),
        ),
      );
    }
    return DefaultTabController(
      length: 2,
      child: Card(
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            ListTile(
              title: Text('${r.softwareName} ${r.version}'),
              subtitle: Text(
                '${r.fileCount} fichiers · ${r.structure.length} éléments · '
                'empreinte structure ${r.structureHash.substring(0, 16)}…',
              ),
            ),
            const TabBar(tabs: [Tab(text: 'SQL (Supabase)'), Tab(text: 'JSON')]),
            Expanded(
              child: TabBarView(
                children: [_Code(r.toSql()), _Code(r.toPrettyJson())],
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class _Code extends StatelessWidget {
  const _Code(this.text);

  final String text;

  @override
  Widget build(BuildContext context) {
    return Stack(
      children: [
        Positioned.fill(
          child: SingleChildScrollView(
            padding: const EdgeInsets.all(12),
            child: SelectableText(
              text,
              style: const TextStyle(fontFamily: 'Consolas', fontSize: 12),
            ),
          ),
        ),
        Positioned(
          right: 12,
          top: 12,
          child: FilledButton.tonalIcon(
            onPressed: () {
              Clipboard.setData(ClipboardData(text: text));
              ScaffoldMessenger.of(
                context,
              ).showSnackBar(const SnackBar(content: Text('Copié !')));
            },
            icon: const Icon(Icons.copy),
            label: const Text('Copier'),
          ),
        ),
      ],
    );
  }
}
