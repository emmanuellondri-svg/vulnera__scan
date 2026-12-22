/// Métadonnées de version d'une base de signatures (locale ou distante).
class SignatureDbVersion {
  const SignatureDbVersion({required this.count, required this.lastUpdate});

  final int count;
  final DateTime? lastUpdate;

  bool sameAs(SignatureDbVersion other) =>
      count == other.count &&
      lastUpdate?.toUtc().millisecondsSinceEpoch ==
          other.lastUpdate?.toUtc().millisecondsSinceEpoch;

  factory SignatureDbVersion.fromJson(Map<String, dynamic> json) =>
      SignatureDbVersion(
        count: (json['count'] as num?)?.toInt() ?? 0,
        lastUpdate: DateTime.tryParse(
          json['last_update']?.toString() ?? '',
        )?.toUtc(),
      );

  Map<String, dynamic> toJson() => {
    'count': count,
    'last_update': lastUpdate?.toIso8601String(),
  };
}

/// Bilan d'une synchronisation avec Supabase.
class SyncResult {
  const SyncResult({
    required this.upToDate,
    this.added = 0,
    this.updated = 0,
    this.removed = 0,
    required this.total,
    required this.syncedAt,
  });

  final bool upToDate;
  final int added;
  final int updated;
  final int removed;
  final int total;
  final DateTime syncedAt;

  String get summary => upToDate
      ? 'La base locale est déjà à jour ($total signatures).'
      : 'Mise à jour terminée : +$added ajoutée(s), $updated modifiée(s), '
            '-$removed supprimée(s). Total : $total.';
}
