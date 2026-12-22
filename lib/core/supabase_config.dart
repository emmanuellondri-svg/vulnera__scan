/// Configuration Supabase par défaut.
///
/// Les valeurs peuvent être fournies à la compilation :
///   flutter run -d windows \
///     --dart-define=SUPABASE_URL=https://xxxx.supabase.co \
///     --dart-define=SUPABASE_ANON_KEY=eyJ...
///
/// Elles peuvent aussi être saisies dans l'écran « Paramètres » de
/// l'application (elles sont alors enregistrées localement).
///
/// La clé "anon" (publishable) est faite pour être utilisée côté client :
/// la sécurité repose sur les politiques RLS définies dans
/// `supabase/schema.sql` (lecture seule pour le rôle anon).
class SupabaseConfig {
  SupabaseConfig._();

  static const String url = String.fromEnvironment('SUPABASE_URL');
  static const String anonKey = String.fromEnvironment('SUPABASE_ANON_KEY');
}
