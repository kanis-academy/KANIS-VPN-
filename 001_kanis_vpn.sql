-- KANIS VPN ✅ : schéma, RLS et fonctions serveur.
-- À exécuter dans Supabase > SQL Editor (une seule fois). Aucune clé secrète n'est stockée ici.

create extension if not exists pgcrypto;

-- ============================================================ TABLES
create table public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  display_name text not null default '',
  phone text not null default '',
  role text not null default 'user' check (role in ('user','reseller','admin')),
  reseller_id uuid references public.profiles(id) on delete set null,
  blocked boolean not null default false,
  created_at timestamptz not null default now()
);

create table public.subscriptions (
  user_id uuid primary key references public.profiles(id) on delete cascade,
  expires_at timestamptz not null,
  updated_at timestamptz not null default now()
);

create table public.activation_codes (
  id uuid primary key default gen_random_uuid(),
  code text not null unique,
  kind text not null check (kind in ('reseller','client')),
  duration_days int not null check (duration_days > 0),
  created_by uuid not null references public.profiles(id),
  reseller_id uuid references public.profiles(id),       -- revendeur propriétaire (codes client)
  used_by uuid references public.profiles(id),
  used_at timestamptz,
  revoked boolean not null default false,
  expires_at timestamptz,                                  -- date limite d'utilisation du code
  created_at timestamptz not null default now()
);

create table public.vpn_files (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  protocol text not null,
  payload text not null,                                   -- lien/JSON de configuration (jamais exposé sans droit)
  owner_id uuid not null references public.profiles(id),
  blocked boolean not null default false,
  created_at timestamptz not null default now()
);

create table public.file_grants (
  file_id uuid not null references public.vpn_files(id) on delete cascade,
  user_id uuid not null references public.profiles(id) on delete cascade,
  created_at timestamptz not null default now(),
  primary key (file_id, user_id)
);

create table public.sales (
  id uuid primary key default gen_random_uuid(),
  reseller_id uuid not null references public.profiles(id),
  code_id uuid references public.activation_codes(id),
  amount numeric(12,2),
  note text not null default '',
  payment_confirmed boolean not null default false,
  confirmed_at timestamptz,
  created_at timestamptz not null default now()
);

create table public.gift_campaigns (
  id uuid primary key default gen_random_uuid(),
  title text not null,
  days int not null check (days > 0),
  active boolean not null default false,
  created_by uuid not null references public.profiles(id),
  created_at timestamptz not null default now()
);

create table public.gift_claims (
  campaign_id uuid not null references public.gift_campaigns(id) on delete cascade,
  user_id uuid not null references public.profiles(id) on delete cascade,
  claimed_at timestamptz not null default now(),
  primary key (campaign_id, user_id)                       -- unicité garantie par la base
);

create table public.announcements (
  id uuid primary key default gen_random_uuid(),
  title text not null,
  body text not null,
  active boolean not null default true,
  created_by uuid not null references public.profiles(id),
  created_at timestamptz not null default now()
);

create table public.connection_history (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references public.profiles(id) on delete cascade,
  profile_name text not null,
  protocol text not null,
  started_at timestamptz not null default now(),
  ended_at timestamptz
);

create table public.audit_log (
  id bigint generated always as identity primary key,
  actor_id uuid,
  action text not null,
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);

-- ============================================================ FONCTIONS UTILITAIRES
create or replace function public.my_role() returns text
language sql stable security definer set search_path = public as
$$ select role from public.profiles where id = auth.uid() $$;

create or replace function public.is_admin() returns boolean
language sql stable security definer set search_path = public as
$$ select coalesce((select role = 'admin' and not blocked from public.profiles where id = auth.uid()), false) $$;

create or replace function public.is_reseller() returns boolean
language sql stable security definer set search_path = public as
$$ select coalesce((select role in ('reseller','admin') and not blocked from public.profiles where id = auth.uid()), false) $$;

create or replace function public.subscription_active(uid uuid) returns boolean
language sql stable security definer set search_path = public as
$$ select coalesce((select expires_at > now() from public.subscriptions where user_id = uid), false)
   and not coalesce((select blocked from public.profiles where id = uid), true) $$;

create or replace function public.audit(p_action text, p_details jsonb) returns void
language sql security definer set search_path = public as
$$ insert into public.audit_log(actor_id, action, details) values (auth.uid(), p_action, coalesce(p_details,'{}'::jsonb)) $$;

create or replace function public.extend_subscription(p_user uuid, p_days int) returns timestamptz
language plpgsql security definer set search_path = public as $$
declare v timestamptz;
begin
  insert into public.subscriptions(user_id, expires_at)
  values (p_user, now() + make_interval(days => p_days))
  on conflict (user_id) do update
    set expires_at = greatest(public.subscriptions.expires_at, now()) + make_interval(days => p_days),
        updated_at = now()
  returning expires_at into v;
  return v;
end $$;

-- ============================================================ INSCRIPTION AUTOMATIQUE
create or replace function public.handle_new_user() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  insert into public.profiles(id, display_name) values (new.id, coalesce(new.raw_user_meta_data->>'display_name',''));
  return new;
end $$;
create trigger on_auth_user_created after insert on auth.users
  for each row execute function public.handle_new_user();

-- Empêche un utilisateur de s'attribuer un rôle, de se débloquer ou de changer de revendeur.
create or replace function public.guard_profile_update() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if current_setting('kanis.bypass', true) = '1' or public.is_admin() then return new; end if;
  if new.role <> old.role or new.blocked <> old.blocked or new.reseller_id is distinct from old.reseller_id or new.id <> old.id then
    raise exception 'forbidden';
  end if;
  return new;
end $$;
create trigger guard_profile_update before update on public.profiles
  for each row execute function public.guard_profile_update();

-- ============================================================ FONCTIONS MÉTIER (vérifications côté serveur)
-- Utilisateur : activer un code (revendeur ou client).
create or replace function public.redeem_code(p_code text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare c public.activation_codes; v timestamptz;
begin
  if auth.uid() is null then raise exception 'not_authenticated'; end if;
  select * into c from public.activation_codes where code = upper(trim(p_code)) for update;
  if not found then raise exception 'invalid_code'; end if;
  if c.revoked then raise exception 'code_revoked'; end if;
  if c.used_by is not null then raise exception 'code_already_used'; end if;
  if c.expires_at is not null and c.expires_at < now() then raise exception 'code_expired'; end if;
  perform set_config('kanis.bypass','1',true);
  if c.kind = 'reseller' then
    update public.profiles set role = case when role = 'admin' then 'admin' else 'reseller' end where id = auth.uid();
    update public.activation_codes set used_by = auth.uid(), used_at = now() where id = c.id;
    perform public.audit('redeem_reseller_code', jsonb_build_object('code_id', c.id));
    return jsonb_build_object('kind','reseller');
  else
    update public.profiles set reseller_id = c.reseller_id where id = auth.uid();
    v := public.extend_subscription(auth.uid(), c.duration_days);
    update public.activation_codes set used_by = auth.uid(), used_at = now() where id = c.id;
    perform public.audit('redeem_client_code', jsonb_build_object('code_id', c.id));
    return jsonb_build_object('kind','client','expires_at', v);
  end if;
end $$;

-- Admin : créer un code d'activation revendeur.
create or replace function public.admin_create_reseller_code(p_days int default 3650, p_valid_days int default 30) returns text
language plpgsql security definer set search_path = public as $$
declare v text := upper(substr(replace(gen_random_uuid()::text,'-',''),1,12));
begin
  if not public.is_admin() then raise exception 'forbidden'; end if;
  insert into public.activation_codes(code, kind, duration_days, created_by, expires_at)
  values (v, 'reseller', greatest(p_days,1), auth.uid(), now() + make_interval(days => p_valid_days));
  perform public.audit('create_reseller_code', jsonb_build_object('code', left(v,4)||'********'));
  return v;
end $$;

-- Revendeur : créer un code client APRÈS confirmation manuelle du paiement.
create or replace function public.create_client_code(p_days int, p_payment_confirmed boolean, p_amount numeric default null, p_note text default '') returns text
language plpgsql security definer set search_path = public as $$
declare v text := upper(substr(replace(gen_random_uuid()::text,'-',''),1,12)); cid uuid;
begin
  if not public.is_reseller() then raise exception 'forbidden'; end if;
  if p_payment_confirmed is not true then raise exception 'payment_not_confirmed'; end if;
  if p_days < 1 or p_days > 3650 then raise exception 'invalid_duration'; end if;
  insert into public.activation_codes(code, kind, duration_days, created_by, reseller_id, expires_at)
  values (v, 'client', p_days, auth.uid(), auth.uid(), now() + interval '30 days') returning id into cid;
  insert into public.sales(reseller_id, code_id, amount, note, payment_confirmed, confirmed_at)
  values (auth.uid(), cid, p_amount, coalesce(p_note,''), true, now());
  perform public.audit('create_client_code', jsonb_build_object('code_id', cid, 'days', p_days));
  return v;
end $$;

-- Admin ou revendeur propriétaire : révoquer un code non utilisé.
create or replace function public.revoke_code(p_id uuid) returns void
language plpgsql security definer set search_path = public as $$
begin
  update public.activation_codes set revoked = true
   where id = p_id and used_by is null and (public.is_admin() or created_by = auth.uid());
  if not found then raise exception 'forbidden_or_not_found'; end if;
  perform public.audit('revoke_code', jsonb_build_object('code_id', p_id));
end $$;

-- Admin : abonnement, blocage utilisateur, blocage fichier.
create or replace function public.admin_set_expiry(p_user uuid, p_expires timestamptz) returns void
language plpgsql security definer set search_path = public as $$
begin
  if not public.is_admin() then raise exception 'forbidden'; end if;
  insert into public.subscriptions(user_id, expires_at) values (p_user, p_expires)
  on conflict (user_id) do update set expires_at = excluded.expires_at, updated_at = now();
  perform public.audit('set_expiry', jsonb_build_object('user', p_user, 'expires_at', p_expires));
end $$;

create or replace function public.admin_set_user_blocked(p_user uuid, p_blocked boolean) returns void
language plpgsql security definer set search_path = public as $$
begin
  if not public.is_admin() then raise exception 'forbidden'; end if;
  perform set_config('kanis.bypass','1',true);
  update public.profiles set blocked = p_blocked where id = p_user;
  perform public.audit('set_user_blocked', jsonb_build_object('user', p_user, 'blocked', p_blocked));
end $$;

create or replace function public.admin_set_file_blocked(p_file uuid, p_blocked boolean) returns void
language plpgsql security definer set search_path = public as $$
begin
  if not public.is_admin() then raise exception 'forbidden'; end if;
  update public.vpn_files set blocked = p_blocked where id = p_file;
  perform public.audit('set_file_blocked', jsonb_build_object('file', p_file, 'blocked', p_blocked));
end $$;

-- Admin : campagnes cadeau.
create or replace function public.admin_create_gift(p_title text, p_days int) returns uuid
language plpgsql security definer set search_path = public as $$
declare v uuid;
begin
  if not public.is_admin() then raise exception 'forbidden'; end if;
  insert into public.gift_campaigns(title, days, active, created_by) values (p_title, p_days, false, auth.uid()) returning id into v;
  perform public.audit('create_gift', jsonb_build_object('campaign', v));
  return v;
end $$;

create or replace function public.admin_set_gift_active(p_campaign uuid, p_active boolean) returns void
language plpgsql security definer set search_path = public as $$
begin
  if not public.is_admin() then raise exception 'forbidden'; end if;
  update public.gift_campaigns set active = p_active where id = p_campaign;
  perform public.audit('set_gift_active', jsonb_build_object('campaign', p_campaign, 'active', p_active));
end $$;

-- Utilisateur : récupérer un cadeau (une seule fois par compte et par campagne).
create or replace function public.claim_gift(p_campaign uuid) returns jsonb
language plpgsql security definer set search_path = public as $$
declare g public.gift_campaigns; v timestamptz;
begin
  if auth.uid() is null then raise exception 'not_authenticated'; end if;
  if exists (select 1 from public.profiles where id = auth.uid() and blocked) then raise exception 'forbidden'; end if;
  select * into g from public.gift_campaigns where id = p_campaign and active;
  if not found then raise exception 'campaign_inactive'; end if;
  begin
    insert into public.gift_claims(campaign_id, user_id) values (p_campaign, auth.uid());
  exception when unique_violation then
    raise exception 'already_claimed';
  end;
  v := public.extend_subscription(auth.uid(), g.days);
  perform public.audit('claim_gift', jsonb_build_object('campaign', p_campaign));
  return jsonb_build_object('days', g.days, 'expires_at', v);
end $$;

-- Revendeur : partager un fichier avec un client (le client doit être rattaché à ce revendeur).
create or replace function public.share_file(p_file uuid, p_user uuid) returns void
language plpgsql security definer set search_path = public as $$
begin
  if not public.is_reseller() then raise exception 'forbidden'; end if;
  if not exists (select 1 from public.vpn_files where id = p_file and (owner_id = auth.uid() or public.is_admin())) then raise exception 'forbidden'; end if;
  if not public.is_admin() and not exists (select 1 from public.profiles where id = p_user and reseller_id = auth.uid()) then raise exception 'not_your_client'; end if;
  insert into public.file_grants(file_id, user_id) values (p_file, p_user) on conflict do nothing;
  perform public.audit('share_file', jsonb_build_object('file', p_file, 'user', p_user));
end $$;

-- ============================================================ RLS
alter table public.profiles           enable row level security;
alter table public.subscriptions      enable row level security;
alter table public.activation_codes   enable row level security;
alter table public.vpn_files          enable row level security;
alter table public.file_grants        enable row level security;
alter table public.sales              enable row level security;
alter table public.gift_campaigns     enable row level security;
alter table public.gift_claims        enable row level security;
alter table public.announcements      enable row level security;
alter table public.connection_history enable row level security;
alter table public.audit_log          enable row level security;

-- profiles
create policy profiles_select on public.profiles for select using (id = auth.uid() or public.is_admin() or reseller_id = auth.uid());
create policy profiles_update_self on public.profiles for update using (id = auth.uid()) with check (id = auth.uid());
create policy profiles_update_admin on public.profiles for update using (public.is_admin());
-- subscriptions (lecture seule côté client ; écriture uniquement via fonctions)
create policy subs_select on public.subscriptions for select using (
  user_id = auth.uid() or public.is_admin()
  or exists (select 1 from public.profiles p where p.id = user_id and p.reseller_id = auth.uid()));
-- activation_codes (lecture seule ; création/révocation via fonctions)
create policy codes_select on public.activation_codes for select using (public.is_admin() or created_by = auth.uid());
-- vpn_files : admin tout ; revendeur ses fichiers ; utilisateur : fichiers partagés, non bloqués, abonnement actif
create policy files_admin on public.vpn_files for all using (public.is_admin()) with check (public.is_admin());
create policy files_owner_select on public.vpn_files for select using (owner_id = auth.uid());
create policy files_owner_insert on public.vpn_files for insert with check (owner_id = auth.uid() and public.is_reseller());
create policy files_owner_update on public.vpn_files for update using (owner_id = auth.uid() and public.is_reseller()) with check (owner_id = auth.uid());
create policy files_owner_delete on public.vpn_files for delete using (owner_id = auth.uid() and public.is_reseller());
create policy files_user_select on public.vpn_files for select using (
  not blocked and public.subscription_active(auth.uid())
  and exists (select 1 from public.file_grants g where g.file_id = public.vpn_files.id and g.user_id = auth.uid()));
-- file_grants
create policy grants_select on public.file_grants for select using (
  user_id = auth.uid() or public.is_admin()
  or exists (select 1 from public.vpn_files f where f.id = file_id and f.owner_id = auth.uid()));
-- sales
create policy sales_select on public.sales for select using (reseller_id = auth.uid() or public.is_admin());
-- gift
create policy gifts_select on public.gift_campaigns for select using (active or public.is_admin());
create policy claims_select on public.gift_claims for select using (user_id = auth.uid() or public.is_admin());
-- announcements
create policy ann_select on public.announcements for select using (active or public.is_admin());
create policy ann_admin on public.announcements for all using (public.is_admin()) with check (public.is_admin());
-- history
create policy hist_select on public.connection_history for select using (user_id = auth.uid() or public.is_admin());
create policy hist_insert on public.connection_history for insert with check (user_id = auth.uid() and public.subscription_active(auth.uid()));
create policy hist_update on public.connection_history for update using (user_id = auth.uid()) with check (user_id = auth.uid());
-- audit
create policy audit_admin on public.audit_log for select using (public.is_admin());

-- ============================================================ DROITS D'EXÉCUTION
revoke all on all functions in schema public from public, anon;
grant execute on function public.my_role(), public.is_admin(), public.is_reseller(), public.subscription_active(uuid) to authenticated;
grant execute on function public.redeem_code(text), public.create_client_code(int, boolean, numeric, text), public.revoke_code(uuid),
  public.claim_gift(uuid), public.share_file(uuid, uuid) to authenticated;
grant execute on function public.admin_create_reseller_code(int, int), public.admin_set_expiry(uuid, timestamptz),
  public.admin_set_user_blocked(uuid, boolean), public.admin_set_file_blocked(uuid, boolean),
  public.admin_create_gift(text, int), public.admin_set_gift_active(uuid, boolean) to authenticated;
-- (extend_subscription et audit ne sont PAS appelables par les clients)

-- ============================================================ PREMIER ADMINISTRATEUR
-- Après avoir créé votre compte dans l'appli, exécutez UNE fois (en remplaçant l'UUID, visible dans Authentication > Users) :
--   update public.profiles set role = 'admin' where id = 'VOTRE-UUID';
