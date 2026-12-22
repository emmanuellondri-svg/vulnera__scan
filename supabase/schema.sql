-- =====================================================================
--  Vulnera Scan - schéma de la base de signatures (Supabase / PostgreSQL)
--  À exécuter dans Supabase > SQL Editor, puis exécuter supabase/seed.sql
-- =====================================================================

-- ---------------------------------------------------------------------
-- 1. Tables
-- ---------------------------------------------------------------------

-- Logiciel (indépendant de la version)
create table if not exists public.software (
  id          uuid primary key default gen_random_uuid(),
  name        text not null,
  vendor      text not null default 'Inconnu',
  created_at  timestamptz not null default now(),
  constraint software_name_vendor_key unique (name, vendor)
);

-- Signature : structure du dossier d'installation d'UNE version
create table if not exists public.signatures (
  id              uuid primary key default gen_random_uuid(),
  software_id     uuid not null references public.software(id) on delete cascade,
  version         text not null,
  -- tableau JSON des chemins relatifs normalisés (minuscules, '/', dossiers suffixés par '/')
  structure       jsonb not null check (jsonb_typeof(structure) = 'array'),
  -- objet JSON { "chemin/fichier": "sha256" } des fichiers clés
  file_hashes     jsonb not null default '{}'::jsonb check (jsonb_typeof(file_hashes) = 'object'),
  -- sha256 de la liste triée des chemins (empreinte globale de la structure)
  structure_hash  text not null,
  created_at      timestamptz not null default now(),
  updated_at      timestamptz not null default now(),
  constraint signatures_software_version_key unique (software_id, version)
);

-- Faille connue affectant une signature (donc une version)
create table if not exists public.vulnerabilities (
  id             uuid primary key default gen_random_uuid(),
  signature_id   uuid not null references public.signatures(id) on delete cascade,
  cve_id         text not null,
  title          text not null,
  severity       text not null check (severity in ('LOW','MEDIUM','HIGH','CRITICAL')),
  cvss           numeric(3,1) check (cvss between 0 and 10),
  description    text not null default '',
  fixed_version  text,
  reference_url  text,
  updated_at     timestamptz not null default now(),
  constraint vulnerabilities_signature_cve_key unique (signature_id, cve_id)
);

create index if not exists signatures_software_idx on public.signatures(software_id);
create index if not exists vulnerabilities_signature_idx on public.vulnerabilities(signature_id);

-- ---------------------------------------------------------------------
-- 2. Horodatage automatique (sert au mécanisme de mise à jour)
-- ---------------------------------------------------------------------

create or replace function public.touch_updated_at()
returns trigger language plpgsql as $$
begin
  new.updated_at := now();
  return new;
end $$;

drop trigger if exists signatures_touch on public.signatures;
create trigger signatures_touch before update on public.signatures
  for each row execute function public.touch_updated_at();

drop trigger if exists vulnerabilities_touch on public.vulnerabilities;
create trigger vulnerabilities_touch before update on public.vulnerabilities
  for each row execute function public.touch_updated_at();

-- Toute modification d'une faille "rajeunit" la signature parente,
-- pour que les clients détectent le changement.
create or replace function public.touch_parent_signature()
returns trigger language plpgsql as $$
begin
  update public.signatures set updated_at = now()
   where id = coalesce(new.signature_id, old.signature_id);
  return null;
end $$;

drop trigger if exists vulnerabilities_touch_parent on public.vulnerabilities;
create trigger vulnerabilities_touch_parent
  after insert or update or delete on public.vulnerabilities
  for each row execute function public.touch_parent_signature();

-- Renommer un logiciel rajeunit aussi ses signatures.
create or replace function public.touch_software_signatures()
returns trigger language plpgsql as $$
begin
  update public.signatures set updated_at = now() where software_id = new.id;
  return null;
end $$;

drop trigger if exists software_touch_children on public.software;
create trigger software_touch_children
  after update on public.software
  for each row execute function public.touch_software_signatures();

-- ---------------------------------------------------------------------
-- 3. Vue consommée par l'application (une ligne par signature)
-- ---------------------------------------------------------------------

create or replace view public.signature_catalog
with (security_invoker = true) as
select
  s.id              as signature_id,
  sw.name           as software_name,
  sw.vendor         as vendor,
  s.version,
  s.structure,
  s.file_hashes,
  s.structure_hash,
  s.updated_at,
  coalesce(
    (select jsonb_agg(jsonb_build_object(
               'id', v.id, 'cve_id', v.cve_id, 'title', v.title,
               'severity', v.severity, 'cvss', v.cvss,
               'description', v.description,
               'fixed_version', v.fixed_version,
               'reference_url', v.reference_url)
             order by v.cvss desc nulls last)
       from public.vulnerabilities v where v.signature_id = s.id),
    '[]'::jsonb) as vulnerabilities
from public.signatures s
join public.software sw on sw.id = s.software_id;

-- Version de la base : le client compare ce couple (nombre, date max) à
-- celui mémorisé lors de sa dernière synchronisation.
create or replace function public.signature_db_version()
returns table (count bigint, last_update timestamptz)
language sql stable security invoker as $$
  select count(*), max(updated_at) from public.signatures;
$$;

-- ---------------------------------------------------------------------
-- 4. Sécurité : lecture seule publique (clé anon), écriture via le
--    tableau de bord Supabase / clé service_role uniquement.
-- ---------------------------------------------------------------------

alter table public.software        enable row level security;
alter table public.signatures      enable row level security;
alter table public.vulnerabilities enable row level security;

drop policy if exists "lecture publique" on public.software;
create policy "lecture publique" on public.software
  for select to anon, authenticated using (true);

drop policy if exists "lecture publique" on public.signatures;
create policy "lecture publique" on public.signatures
  for select to anon, authenticated using (true);

drop policy if exists "lecture publique" on public.vulnerabilities;
create policy "lecture publique" on public.vulnerabilities
  for select to anon, authenticated using (true);

grant select on public.signature_catalog to anon, authenticated;
grant execute on function public.signature_db_version() to anon, authenticated;
