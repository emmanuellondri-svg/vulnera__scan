# Vulnera Scan

Application Flutter **desktop (Windows / Linux)** qui analyse les dossiers d'installation
des logiciels et détecte les versions vulnérables à partir d'une **signature de structure
de dossier**. Les signatures sont stockées dans une base **Supabase** en ligne et une copie
locale est maintenue à jour par un mécanisme de synchronisation.

## Fonctionnalités

| Fonction | Description |
|---|---|
| **Scan des dossiers** | Parcours récursif d'un dossier (ex. `C:\Program Files`) avec progression, annulation et gestion des dossiers inaccessibles. |
| **Mise à jour des signatures** | Vérification de la version distante (`signature_db_version()`), téléchargement uniquement si elle a changé, différentiel ajouts / modifications / suppressions, écriture atomique de la copie locale. Fonctionne hors ligne avec la dernière copie. |
| **Détection des failles** | Correspondance structure + empreintes SHA‑256 des fichiers clés ⇒ identification de la version exacte, puis liste des CVE, gravité, CVSS et version corrective. |
| **Rapport** | Tableau de bord, résultats filtrables, export **TXT** et **CSV**. |
| **Générateur de signatures** | Dans l'application (onglet *Générateur*) **et** en ligne de commande (`tool/signature_generator.dart`). Produit le SQL à exécuter dans Supabase. |

## Architecture MVVM

```
lib/
├── core/            fingerprint.dart, signature_builder.dart  (Dart pur, partagé avec l'outil CLI)
├── models/          SoftwareSignature, Vulnerability, ScanReport, SyncResult, AppSettings
├── services/        FolderScannerService, DetectionEngine, RemoteSignatureService (Supabase),
│                    LocalSignatureStore (JSON), SettingsStore, ReportExporter
├── repositories/    SignatureRepository  (local + distant, synchronisation)
├── viewmodels/      ScanViewModel, SignaturesViewModel, GeneratorViewModel, SettingsViewModel
└── views/           HomeShell, Dashboard, Scan, Signatures, Generator, Settings
```

Les **Views** n'accèdent qu'aux **ViewModels** (via `provider` / `ChangeNotifier`) ;
les ViewModels utilisent le **Repository** et les **Services** ; les **Models** sont de
simples objets de données. Détails : [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Installation

### 1. Base Supabase
1. Créer un projet sur <https://supabase.com>.
2. *SQL Editor* → exécuter [`supabase/schema.sql`](supabase/schema.sql) (tables, vue, fonction, RLS).
3. *SQL Editor* → exécuter [`supabase/seed.sql`](supabase/seed.sql) (signatures de test).
4. *Project Settings → API* : relever l'**URL** et la clé **anon / publishable**.

### 2. Application
```bash
flutter pub get
flutter run -d windows        # ou -d linux
```
Puis onglet **Paramètres** → saisir l'URL et la clé → *Enregistrer et tester la connexion*
→ onglet **Signatures** → *Mettre à jour*.

(Alternative : `--dart-define=SUPABASE_URL=... --dart-define=SUPABASE_ANON_KEY=...`.)

### 3. Tester
Onglet **Scanner** → *Parcourir…* → `test_data/Program Files` → *Lancer le scan*.

Résultat attendu :

| Dossier | Détection | Statut |
|---|---|---|
| `7-Zip` | 7-Zip **24.06** (et non 24.09 : même structure, empreinte différente) | Vulnérable – CVE-2024-11477, CVE-2025-0411 |
| `WinRAR` | WinRAR 6.22 – 94 % (`WinRAR.chm` absent, toléré par le seuil de 90 %) | Vulnérable – 4 CVE |
| `Notepad++` | Notepad++ 8.5.6 | Vulnérable – CVE-2023-40031 |
| `VideoLAN/VLC` | VLC media player 3.0.21 (détecté dans un sous‑dossier) | Sain |
| `MonOutilMaison` | — | Non identifié |

Les fichiers de `test_data` sont de simples fichiers texte : ils imitent la structure des
vrais logiciels, sans en être des copies. Les CVE sont réelles. Le statut « Sain » signifie
seulement qu'aucune faille n'est enregistrée pour cette version dans la base de test.

### Démonstration de la mise à jour
1. Onglet **Générateur** → dossier `test_data/Program Files/MonOutilMaison`, nom
   `MonOutilMaison`, version `1.0`, une CVE fictive → *Générer*.
2. Copier le SQL → Supabase *SQL Editor* → *Run*.
3. Onglet **Signatures** → *Vérifier* (mise à jour disponible) → *Mettre à jour* (+1 ajoutée).
4. Relancer le scan : `MonOutilMaison` est maintenant détecté.

## Générateur en ligne de commande

```bash
# Une signature
dart run tool/signature_generator.dart --path "test_data/references/7-Zip 24.06" \
  --name 7-Zip --vendor "Igor Pavlov" --version 24.06 --keys 7z.dll,7z.exe \
  --cve "CVE-2025-0411|Contournement de Mark-of-the-Web|HIGH|7.0|24.09"

# Toutes les signatures de test (régénère supabase/seed.sql)
dart run tool/signature_generator.dart --manifest tool/test_manifest.json --out supabase/seed.sql
```

## Tests

```bash
flutter test
```
Ils couvrent la détection (choix de version par empreinte, sous-dossiers, seuil, fichier
clé altéré, dossiers inconnus) et la synchronisation (première synchro, aucune
modification, différentiel, persistance).
