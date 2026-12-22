import '../core/supabase_config.dart';

/// Paramètres de l'application, persistés localement.
class AppSettings {
  const AppSettings({
    required this.supabaseUrl,
    required this.supabaseAnonKey,
    this.matchThreshold = 0.9,
    this.checkUpdatesOnStartup = true,
    this.lastScanFolder,
  });

  final String supabaseUrl;
  final String supabaseAnonKey;

  /// Proportion minimale des éléments de la signature qui doivent être
  /// présents pour considérer un logiciel comme détecté.
  final double matchThreshold;
  final bool checkUpdatesOnStartup;
  final String? lastScanFolder;

  bool get isSupabaseConfigured =>
      supabaseUrl.startsWith('http') && supabaseAnonKey.isNotEmpty;

  factory AppSettings.defaults() => const AppSettings(
    supabaseUrl: SupabaseConfig.url,
    supabaseAnonKey: SupabaseConfig.anonKey,
  );

  AppSettings copyWith({
    String? supabaseUrl,
    String? supabaseAnonKey,
    double? matchThreshold,
    bool? checkUpdatesOnStartup,
    String? lastScanFolder,
  }) => AppSettings(
    supabaseUrl: supabaseUrl ?? this.supabaseUrl,
    supabaseAnonKey: supabaseAnonKey ?? this.supabaseAnonKey,
    matchThreshold: matchThreshold ?? this.matchThreshold,
    checkUpdatesOnStartup: checkUpdatesOnStartup ?? this.checkUpdatesOnStartup,
    lastScanFolder: lastScanFolder ?? this.lastScanFolder,
  );

  factory AppSettings.fromJson(Map<String, dynamic> json) {
    final d = AppSettings.defaults();
    String pick(String key, String fallback) {
      final v = (json[key] as String?)?.trim() ?? '';
      return v.isEmpty ? fallback : v;
    }

    return AppSettings(
      supabaseUrl: pick('supabase_url', d.supabaseUrl),
      supabaseAnonKey: pick('supabase_anon_key', d.supabaseAnonKey),
      matchThreshold: ((json['match_threshold'] as num?)?.toDouble() ?? 0.9)
          .clamp(0.5, 1.0),
      checkUpdatesOnStartup: json['check_updates_on_startup'] as bool? ?? true,
      lastScanFolder: json['last_scan_folder'] as String?,
    );
  }

  Map<String, dynamic> toJson() => {
    'supabase_url': supabaseUrl,
    'supabase_anon_key': supabaseAnonKey,
    'match_threshold': matchThreshold,
    'check_updates_on_startup': checkUpdatesOnStartup,
    'last_scan_folder': lastScanFolder,
  };
}
