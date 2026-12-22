import '../models/software_signature.dart';
import '../models/sync_result.dart';
import '../services/local_signature_store.dart';
import '../services/remote_signature_service.dart';

/// Point d'accès unique aux signatures pour les ViewModels.
///
/// Le scan travaille TOUJOURS sur la copie locale (fonctionne hors ligne).
/// La synchronisation compare la version distante à celle enregistrée lors
/// de la dernière mise à jour et ne télécharge que si elle a changé.
class SignatureRepository {
  SignatureRepository({required this._remote, required this._local});

  final RemoteSignatureService _remote;
  final LocalSignatureStore _local;

  LocalSignatureDb _cache = LocalSignatureDb.empty;

  LocalSignatureDb get localDb => _cache;
  List<SoftwareSignature> get signatures => _cache.signatures;

  Future<LocalSignatureDb> loadLocal() async => _cache = await _local.load();

  Future<String> localDbLocation() => _local.location();

  /// Vérifie si une mise à jour est disponible (sans rien télécharger).
  Future<bool> isUpdateAvailable(String url, String anonKey) async {
    final remoteVersion = await _remote.fetchVersion(url, anonKey);
    final localVersion = _cache.remoteVersion;
    return localVersion == null || !remoteVersion.sameAs(localVersion);
  }

  /// Met à jour la copie locale à partir de Supabase.
  Future<SyncResult> synchronize(
    String url,
    String anonKey, {
    bool force = false,
  }) async {
    final remoteVersion = await _remote.fetchVersion(url, anonKey);
    final localVersion = _cache.remoteVersion;
    final now = DateTime.now();

    if (!force && localVersion != null && remoteVersion.sameAs(localVersion)) {
      _cache = LocalSignatureDb(
        signatures: _cache.signatures,
        remoteVersion: localVersion,
        syncedAt: now,
      );
      await _local.save(_cache);
      return SyncResult(
        upToDate: true,
        total: _cache.signatures.length,
        syncedAt: now,
      );
    }

    final fresh = await _remote.fetchAll(url, anonKey);

    // Calcul du différentiel pour informer l'utilisateur.
    final old = {for (final s in _cache.signatures) s.id: s};
    var added = 0, updated = 0;
    for (final s in fresh) {
      final previous = old.remove(s.id);
      if (previous == null) {
        added++;
      } else if (previous.updatedAt != s.updatedAt) {
        updated++;
      }
    }
    final removed = old.length;

    _cache = LocalSignatureDb(
      signatures: fresh,
      remoteVersion: remoteVersion,
      syncedAt: now,
    );
    await _local.save(_cache);

    return SyncResult(
      upToDate: added == 0 && updated == 0 && removed == 0,
      added: added,
      updated: updated,
      removed: removed,
      total: fresh.length,
      syncedAt: now,
    );
  }
}
