-- Généré par tool/signature_generator.dart le 2026-12-22T12:53:44.150266
-- À exécuter APRÈS supabase/schema.sql

-- Signature : 7-Zip 24.06 (Igor Pavlov)
-- 17 fichiers, 18 éléments, 2 empreinte(s) SHA-256
with sw as (
  insert into public.software (name, vendor)
  values ('7-Zip', 'Igor Pavlov')
  on conflict (name, vendor) do update set name = excluded.name
  returning id
), sig as (
  insert into public.signatures
    (software_id, version, structure, file_hashes, structure_hash)
  select sw.id, '24.06',
    '["7-zip.dll","7-zip32.dll","7z.dll","7z.exe","7z.sfx","7zcon.sfx","7zfm.exe","7zg.exe","descript.ion","history.txt","lang/","lang/de.txt","lang/en.ttt","lang/es.txt","lang/fr.txt","license.txt","readme.txt","uninstall.exe"]'::jsonb,
    '{"7z.dll":"b0ca76800940bb2bbf934c685f3a02dc178563c11c1712e5a2691a599a06bc5c","7z.exe":"1cfc1ff7fd34547dfa6b0284043511e9d8d7bcae7a95b0632d2cb8029a473b32"}'::jsonb,
    'cb4f7dff67dfe4373f8fbfab0579ba8adf47168a50c8d70be926741582bebdec'
  from sw
  on conflict (software_id, version) do update set
    structure = excluded.structure,
    file_hashes = excluded.file_hashes,
    structure_hash = excluded.structure_hash
  returning id
)
insert into public.vulnerabilities
  (signature_id, cve_id, title, severity, cvss, description, fixed_version, reference_url)
select sig.id, v.* from sig, (values
  ('CVE-2024-11477', 'Exécution de code via la décompression Zstandard', 'HIGH', 7.8::numeric, 'Un dépassement d''entier (integer underflow) dans le décodeur Zstandard permet l''exécution de code arbitraire à l''ouverture d''une archive piégée.', '24.07', 'https://nvd.nist.gov/vuln/detail/CVE-2024-11477'),
  ('CVE-2025-0411', 'Contournement de Mark-of-the-Web', 'HIGH', 7.0::numeric, 'Les fichiers extraits d''une archive imbriquée ne reçoivent pas l''attribut Mark-of-the-Web, ce qui contourne les protections SmartScreen de Windows.', '24.09', 'https://nvd.nist.gov/vuln/detail/CVE-2025-0411')
) as v(cve_id, title, severity, cvss, description, fixed_version, reference_url)
on conflict (signature_id, cve_id) do update set
  title = excluded.title, severity = excluded.severity,
  cvss = excluded.cvss, description = excluded.description,
  fixed_version = excluded.fixed_version,
  reference_url = excluded.reference_url;


-- Signature : 7-Zip 24.09 (Igor Pavlov)
-- 17 fichiers, 18 éléments, 2 empreinte(s) SHA-256
with sw as (
  insert into public.software (name, vendor)
  values ('7-Zip', 'Igor Pavlov')
  on conflict (name, vendor) do update set name = excluded.name
  returning id
), sig as (
  insert into public.signatures
    (software_id, version, structure, file_hashes, structure_hash)
  select sw.id, '24.09',
    '["7-zip.dll","7-zip32.dll","7z.dll","7z.exe","7z.sfx","7zcon.sfx","7zfm.exe","7zg.exe","descript.ion","history.txt","lang/","lang/de.txt","lang/en.ttt","lang/es.txt","lang/fr.txt","license.txt","readme.txt","uninstall.exe"]'::jsonb,
    '{"7z.dll":"0186e26e0c6f1aa7b44bde06376af0762ef898fcaf6157c19a419fad6fd829fc","7z.exe":"943caed2093c9eae1c95f417ae2a87e5da1ae77d2fb42b77e4a5ded734f11108"}'::jsonb,
    'cb4f7dff67dfe4373f8fbfab0579ba8adf47168a50c8d70be926741582bebdec'
  from sw
  on conflict (software_id, version) do update set
    structure = excluded.structure,
    file_hashes = excluded.file_hashes,
    structure_hash = excluded.structure_hash
  returning id
)
select id from sig;


-- Signature : WinRAR 6.22 (RARLAB)
-- 17 fichiers, 18 éléments, 2 empreinte(s) SHA-256
with sw as (
  insert into public.software (name, vendor)
  values ('WinRAR', 'RARLAB')
  on conflict (name, vendor) do update set name = excluded.name
  returning id
), sig as (
  insert into public.signatures
    (software_id, version, structure, file_hashes, structure_hash)
  select sw.id, '6.22',
    '["default.sfx","descript.ion","formats/","formats/readme.txt","license.txt","order.htm","rar.exe","rar.txt","rarext.dll","rarext32.dll","readme.txt","uninstall.exe","unrar.exe","whatsnew.txt","wincon.sfx","winrar.chm","winrar.exe","zip.sfx"]'::jsonb,
    '{"winrar.exe":"4d416e8b40fe490ef78fb75613ebc4677978e6dd7524ad6f8a820565277ba517","rarext.dll":"6bc37990eb1d1a7d533b5df38302af2f3a29093931c426fbfaaa061c8c8a1c59"}'::jsonb,
    'ab1827505dfc15bbf7953d224c3324b3bba668ad2a3a0496738fdc6cf249ef34'
  from sw
  on conflict (software_id, version) do update set
    structure = excluded.structure,
    file_hashes = excluded.file_hashes,
    structure_hash = excluded.structure_hash
  returning id
)
insert into public.vulnerabilities
  (signature_id, cve_id, title, severity, cvss, description, fixed_version, reference_url)
select sig.id, v.* from sig, (values
  ('CVE-2023-38831', 'Usurpation d''extension de fichier dans les archives ZIP', 'HIGH', 7.8::numeric, 'Un fichier légitime et un dossier portant le même nom permettent d''exécuter un script lorsque l''utilisateur ouvre le fichier. Exploitée activement en 2023.', '6.23', 'https://nvd.nist.gov/vuln/detail/CVE-2023-38831'),
  ('CVE-2023-40477', 'Exécution de code via les volumes de récupération', 'HIGH', 7.8::numeric, 'Validation insuffisante lors du traitement des volumes de récupération, permettant une écriture mémoire hors limites.', '6.23', 'https://nvd.nist.gov/vuln/detail/CVE-2023-40477'),
  ('CVE-2025-6218', 'Traversée de répertoire lors de l''extraction', 'HIGH', 7.8::numeric, 'Un chemin forgé dans l''archive permet d''écrire des fichiers en dehors du dossier d''extraction.', '7.12', 'https://nvd.nist.gov/vuln/detail/CVE-2025-6218'),
  ('CVE-2025-8088', 'Traversée de répertoire via les flux de données alternatifs (ADS)', 'HIGH', 8.4::numeric, 'Les flux NTFS alternatifs permettent de déposer des fichiers (ex. dans le dossier Démarrage). Exploitée activement en 2025.', '7.13', 'https://nvd.nist.gov/vuln/detail/CVE-2025-8088')
) as v(cve_id, title, severity, cvss, description, fixed_version, reference_url)
on conflict (signature_id, cve_id) do update set
  title = excluded.title, severity = excluded.severity,
  cvss = excluded.cvss, description = excluded.description,
  fixed_version = excluded.fixed_version,
  reference_url = excluded.reference_url;


-- Signature : WinRAR 7.01 (RARLAB)
-- 18 fichiers, 19 éléments, 2 empreinte(s) SHA-256
with sw as (
  insert into public.software (name, vendor)
  values ('WinRAR', 'RARLAB')
  on conflict (name, vendor) do update set name = excluded.name
  returning id
), sig as (
  insert into public.signatures
    (software_id, version, structure, file_hashes, structure_hash)
  select sw.id, '7.01',
    '["default.sfx","descript.ion","formats/","formats/readme.txt","license.txt","order.htm","rar.exe","rar.txt","rarext.dll","rarext32.dll","rarfiles.lst","readme.txt","uninstall.exe","unrar.exe","whatsnew.txt","wincon.sfx","winrar.chm","winrar.exe","zip.sfx"]'::jsonb,
    '{"winrar.exe":"25e0927a69d40723d8b9abd1a4986532ed46d7a612e4f4eca4317c3202e1ee53","rarext.dll":"cf4cfc0cacfef4fbd5df076cce6b90cefdd6a2d142000a962931a50a83bba208"}'::jsonb,
    'cc7ecbf381598e3c941992ce47ea348848b9f2b283d8b6730daf9a31a061f33a'
  from sw
  on conflict (software_id, version) do update set
    structure = excluded.structure,
    file_hashes = excluded.file_hashes,
    structure_hash = excluded.structure_hash
  returning id
)
insert into public.vulnerabilities
  (signature_id, cve_id, title, severity, cvss, description, fixed_version, reference_url)
select sig.id, v.* from sig, (values
  ('CVE-2025-6218', 'Traversée de répertoire lors de l''extraction', 'HIGH', 7.8::numeric, 'Un chemin forgé dans l''archive permet d''écrire des fichiers en dehors du dossier d''extraction.', '7.12', 'https://nvd.nist.gov/vuln/detail/CVE-2025-6218'),
  ('CVE-2025-8088', 'Traversée de répertoire via les flux de données alternatifs (ADS)', 'HIGH', 8.4::numeric, 'Les flux NTFS alternatifs permettent de déposer des fichiers (ex. dans le dossier Démarrage). Exploitée activement en 2025.', '7.13', 'https://nvd.nist.gov/vuln/detail/CVE-2025-8088')
) as v(cve_id, title, severity, cvss, description, fixed_version, reference_url)
on conflict (signature_id, cve_id) do update set
  title = excluded.title, severity = excluded.severity,
  cvss = excluded.cvss, description = excluded.description,
  fixed_version = excluded.fixed_version,
  reference_url = excluded.reference_url;


-- Signature : Notepad++ 8.5.6 (Don Ho)
-- 20 fichiers, 28 éléments, 1 empreinte(s) SHA-256
with sw as (
  insert into public.software (name, vendor)
  values ('Notepad++', 'Don Ho')
  on conflict (name, vendor) do update set name = excluded.name
  returning id
), sig as (
  insert into public.signatures
    (software_id, version, structure, file_hashes, structure_hash)
  select sw.id, '8.5.6',
    '["autocompletion/","autocompletion/c.xml","autocompletion/python.xml","change.log","config.model.xml","contextmenu.xml","langs.model.xml","license","localization/","localization/english.xml","localization/french.xml","notepad++.exe","plugins/","plugins/mimetools/","plugins/mimetools/mimetools.dll","plugins/nppconverter/","plugins/nppconverter/nppconverter.dll","plugins/nppexport/","plugins/nppexport/nppexport.dll","readme.txt","shortcuts.xml","stylers.model.xml","themes/","themes/darkmodedefault.xml","uninstall.exe","updater/","updater/gup.exe","updater/libcurl.dll"]'::jsonb,
    '{"notepad++.exe":"7ba3e13b5935ea1a6336277f6c37ea03827321f544115d29338e42965a7f2294"}'::jsonb,
    'd4fe0e2ce24c1bd48cccfafc557a8e7e27a59f4a52bb945519c852af10b8adf4'
  from sw
  on conflict (software_id, version) do update set
    structure = excluded.structure,
    file_hashes = excluded.file_hashes,
    structure_hash = excluded.structure_hash
  returning id
)
insert into public.vulnerabilities
  (signature_id, cve_id, title, severity, cvss, description, fixed_version, reference_url)
select sig.id, v.* from sig, (values
  ('CVE-2023-40031', 'Dépassement de tampon dans la conversion UTF-16', 'HIGH', 7.8::numeric, 'Un dépassement de tampon sur le tas lors de la conversion d''encodage peut mener à l''exécution de code à l''ouverture d''un fichier piégé.', '8.5.7', 'https://nvd.nist.gov/vuln/detail/CVE-2023-40031')
) as v(cve_id, title, severity, cvss, description, fixed_version, reference_url)
on conflict (signature_id, cve_id) do update set
  title = excluded.title, severity = excluded.severity,
  cvss = excluded.cvss, description = excluded.description,
  fixed_version = excluded.fixed_version,
  reference_url = excluded.reference_url;


-- Signature : Notepad++ 8.5.7 (Don Ho)
-- 20 fichiers, 28 éléments, 1 empreinte(s) SHA-256
with sw as (
  insert into public.software (name, vendor)
  values ('Notepad++', 'Don Ho')
  on conflict (name, vendor) do update set name = excluded.name
  returning id
), sig as (
  insert into public.signatures
    (software_id, version, structure, file_hashes, structure_hash)
  select sw.id, '8.5.7',
    '["autocompletion/","autocompletion/c.xml","autocompletion/python.xml","change.log","config.model.xml","contextmenu.xml","langs.model.xml","license","localization/","localization/english.xml","localization/french.xml","notepad++.exe","plugins/","plugins/mimetools/","plugins/mimetools/mimetools.dll","plugins/nppconverter/","plugins/nppconverter/nppconverter.dll","plugins/nppexport/","plugins/nppexport/nppexport.dll","readme.txt","shortcuts.xml","stylers.model.xml","themes/","themes/darkmodedefault.xml","uninstall.exe","updater/","updater/gup.exe","updater/libcurl.dll"]'::jsonb,
    '{"notepad++.exe":"142a1296523b080e2176f94ef2ac11991c476bfe30e51c68a5afea157486d71a"}'::jsonb,
    'd4fe0e2ce24c1bd48cccfafc557a8e7e27a59f4a52bb945519c852af10b8adf4'
  from sw
  on conflict (software_id, version) do update set
    structure = excluded.structure,
    file_hashes = excluded.file_hashes,
    structure_hash = excluded.structure_hash
  returning id
)
select id from sig;


-- Signature : VLC media player 3.0.21 (VideoLAN)
-- 15 fichiers, 25 éléments, 2 empreinte(s) SHA-256
with sw as (
  insert into public.software (name, vendor)
  values ('VLC media player', 'VideoLAN')
  on conflict (name, vendor) do update set name = excluded.name
  returning id
), sig as (
  insert into public.signatures
    (software_id, version, structure, file_hashes, structure_hash)
  select sw.id, '3.0.21',
    '["axvlc.dll","copying.txt","libvlc.dll","libvlccore.dll","locale/","locale/fr/","locale/fr/lc_messages/","locale/fr/lc_messages/vlc.mo","lua/","lua/intf/","lua/intf/http.lua","news.txt","npvlc.dll","plugins/","plugins/access/","plugins/access/libfilesystem_plugin.dll","plugins/codec/","plugins/codec/libavcodec_plugin.dll","plugins/video_output/","plugins/video_output/libdirect3d11_plugin.dll","readme.txt","skins/","skins/default.vlt","uninstall.exe","vlc.exe"]'::jsonb,
    '{"vlc.exe":"7934dc2817c041e1340319ef02337e22e9f742e5c59d20ec96ab75c27aca277e","libvlc.dll":"4c35084121c525374a9b433e97774a864262ad12f719a9846d2b7ea00968f272"}'::jsonb,
    '60e7c03a70930a927f601ad7ee0c4e3f55460e7e435d899c1f6140e4b4061e6c'
  from sw
  on conflict (software_id, version) do update set
    structure = excluded.structure,
    file_hashes = excluded.file_hashes,
    structure_hash = excluded.structure_hash
  returning id
)
select id from sig;


