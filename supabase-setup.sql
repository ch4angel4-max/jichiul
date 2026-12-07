-- =====================================================================
--  지치울 책모아 마을 · Supabase 데이터베이스 설정
--  사용법: Supabase 대시보드 → SQL Editor → New query →
--          이 파일 내용을 모두 붙여 넣고 Run 을 한 번 누르세요.
--  여러 번 실행해도 기존 기록은 지워지지 않아요(함수만 새로 바뀌어요).
-- =====================================================================

create extension if not exists pgcrypto with schema extensions;

-- ---------- 표 ----------
create table if not exists public.kids (
  id           uuid primary key default gen_random_uuid(),
  code         text unique not null,
  nick         text not null,
  pin_hash     text,
  failed       int  not null default 0,
  locked_until timestamptz,
  sample       boolean not null default false,
  created_at   timestamptz not null default now()
);

create table if not exists public.kid_state (
  kid_id     uuid primary key references public.kids(id) on delete cascade,
  data       jsonb not null default '{}'::jsonb,
  version    int   not null default 1,
  updated_at timestamptz not null default now()
);

create table if not exists public.sessions (
  token      text primary key,
  kind       text not null check (kind in ('kid','admin')),
  kid_id     uuid references public.kids(id) on delete cascade,
  expires_at timestamptz not null
);

create table if not exists public.app_config (
  id                 int primary key default 1 check (id = 1),
  admin_hash         text,
  admin_failed       int not null default 0,
  admin_locked_until timestamptz
);
insert into public.app_config (id) values (1) on conflict do nothing;

create table if not exists public.shared (
  key  text primary key,
  data jsonb not null
);
insert into public.shared (key, data) values
  ('missions', '[]'::jsonb), ('goals', '{}'::jsonb), ('featured', '[]'::jsonb)
on conflict do nothing;

create table if not exists public.recs (
  id         uuid primary key default gen_random_uuid(),
  kid_id     uuid references public.kids(id) on delete cascade,
  nick       text not null,
  title      text not null,
  author     text,
  genre      text,
  reason     text not null,
  status     text not null default 'wait' check (status in ('wait','ok','no')),
  created_at timestamptz not null default now()
);

create table if not exists public.grants (
  id         uuid primary key default gen_random_uuid(),
  kid_id     uuid references public.kids(id) on delete cascade,
  key        text,
  coins      int not null default 0,
  label      text,
  msg        text,
  claimed    boolean not null default false,
  created_at timestamptz not null default now()
);

-- 표는 브라우저에서 직접 읽거나 쓸 수 없게 막고, 아래 함수로만 다뤄요.
alter table public.kids       enable row level security;
alter table public.kid_state  enable row level security;
alter table public.sessions   enable row level security;
alter table public.app_config enable row level security;
alter table public.shared     enable row level security;
alter table public.recs       enable row level security;
alter table public.grants     enable row level security;
revoke all on public.kids, public.kid_state, public.sessions, public.app_config,
              public.shared, public.recs, public.grants from anon, authenticated;

-- ---------- 내부 도우미 ----------
create or replace function public._sess(p_token text, p_kind text)
returns uuid language plpgsql security definer set search_path = public, extensions as $$
declare s public.sessions;
begin
  select * into s from public.sessions
   where token = p_token and kind = p_kind and expires_at > now();
  if not found then raise exception 'SESSION'; end if;
  return coalesce(s.kid_id, '00000000-0000-0000-0000-000000000000'::uuid);
end $$;

create or replace function public._new_token()
returns text language sql security definer set search_path = public, extensions as $$
  select encode(extensions.gen_random_bytes(24), 'hex')
$$;

create or replace function public._new_code()
returns text language plpgsql security definer set search_path = public, extensions as $$
declare c text;
begin
  loop
    c := 'JC-' || lpad((1000 + floor(random() * 9000))::int::text, 4, '0');
    exit when not exists (select 1 from public.kids where code = c);
  end loop;
  return c;
end $$;

create or replace function public._kid_payload(p_kid uuid, p_token text)
returns jsonb language sql security definer set search_path = public, extensions as $$
  select jsonb_build_object(
    'token', p_token,
    'kid', jsonb_build_object('id', k.id, 'code', k.code, 'nick', k.nick, 'sample', k.sample),
    'state', jsonb_build_object('data', coalesce(s.data, '{}'::jsonb), 'version', coalesce(s.version, 1)))
  from public.kids k left join public.kid_state s on s.kid_id = k.id
  where k.id = p_kid
$$;

-- ---------- 어린이용 ----------
create or replace function public.kid_login(p_code text, p_pin text)
returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare k public.kids; t text; first boolean := false;
begin
  if p_pin is null or p_pin !~ '^[0-9]{4}$' then return jsonb_build_object('error', 'PIN_FORMAT'); end if;
  select * into k from public.kids where code = upper(trim(p_code));
  if not found then perform pg_sleep(0.3); return jsonb_build_object('error', 'NO_CODE'); end if;
  if k.locked_until is not null and k.locked_until > now() then return jsonb_build_object('error', 'LOCKED'); end if;
  if k.pin_hash is null then
    update public.kids set pin_hash = extensions.crypt(p_pin, extensions.gen_salt('bf')), failed = 0, locked_until = null where id = k.id;
    first := true;
  elsif k.pin_hash <> extensions.crypt(p_pin, k.pin_hash) then
    update public.kids set failed = failed + 1,
           locked_until = case when failed + 1 >= 5 then now() + interval '10 minutes' else null end
     where id = k.id;
    return jsonb_build_object('error', case when k.failed + 1 >= 5 then 'LOCKED' else 'BAD_PIN' end);
  else
    update public.kids set failed = 0, locked_until = null where id = k.id;
  end if;
  delete from public.sessions where expires_at < now();
  insert into public.kid_state (kid_id) values (k.id) on conflict do nothing;
  t := public._new_token();
  insert into public.sessions (token, kind, kid_id, expires_at) values (t, 'kid', k.id, now() + interval '14 days');
  return public._kid_payload(k.id, t) || jsonb_build_object('first_pin', first);
end $$;

create or replace function public.kid_session(p_token text)
returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare kid uuid := public._sess(p_token, 'kid');
begin
  return public._kid_payload(kid, p_token);
end $$;

create or replace function public.kid_save(p_token text, p_data jsonb, p_version int)
returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare kid uuid := public._sess(p_token, 'kid'); v int;
begin
  if octet_length(p_data::text) > 3000000 then return jsonb_build_object('error', 'TOO_BIG'); end if;
  update public.kid_state set data = p_data, version = version + 1, updated_at = now()
   where kid_id = kid and version = p_version
   returning version into v;
  if v is null then return jsonb_build_object('error', 'CONFLICT'); end if;
  return jsonb_build_object('version', v);
end $$;

create or replace function public.kid_public(p_token text, p_ym text)
returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare kid uuid := public._sess(p_token, 'kid'); st jsonb; res jsonb;
begin
  with b as (
    select e from public.kid_state s
    cross join lateral jsonb_array_elements(case when jsonb_typeof(s.data->'books') = 'array' then s.data->'books' else '[]'::jsonb end) e
  )
  select jsonb_build_object(
    'total', (select count(*) from b),
    'month', (select count(*) from b where e->>'created' like p_ym || '%'),
    'genres', coalesce((select jsonb_object_agg(g, c) from (select e->>'genre' g, count(*) c from b group by 1) x), '{}'::jsonb))
  into st;
  select jsonb_build_object(
    'stats', st,
    'missions', (select data from public.shared where key = 'missions'),
    'goals', (select data from public.shared where key = 'goals'),
    'featured', coalesce((select jsonb_agg(case when f->>'uid' = kid::text then f else f - 'uid' - 'rid' end)
                          from jsonb_array_elements((select data from public.shared where key = 'featured')) f), '[]'::jsonb),
    'recs', coalesce((select jsonb_agg(jsonb_build_object(
               'id', r.id, 'uid', case when r.kid_id = kid then r.kid_id end, 'nick', r.nick, 'title', r.title,
               'author', r.author, 'genre', r.genre, 'reason', r.reason, 'status', r.status,
               'created', to_char(r.created_at at time zone 'Asia/Seoul', 'YYYY-MM-DD')) order by r.created_at)
             from public.recs r where r.status = 'ok' or r.kid_id = kid), '[]'::jsonb),
    'grants', coalesce((select jsonb_agg(jsonb_build_object('id', g.id, 'key', g.key, 'coins', g.coins, 'label', g.label, 'msg', g.msg))
             from public.grants g where g.kid_id = kid and not g.claimed), '[]'::jsonb))
  into res;
  return res;
end $$;

create or replace function public.kid_add_rec(p_token text, p_title text, p_author text, p_genre text, p_reason text)
returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare kid uuid := public._sess(p_token, 'kid'); n text;
begin
  if length(trim(coalesce(p_title, ''))) = 0 or length(p_title) > 80 or length(coalesce(p_reason, '')) < 5 or length(p_reason) > 150 then
    return jsonb_build_object('error', 'INVALID'); end if;
  if (select count(*) from public.recs where kid_id = kid and status = 'wait') >= 10 then
    return jsonb_build_object('error', 'TOO_MANY'); end if;
  select nick into n from public.kids where id = kid;
  insert into public.recs (kid_id, nick, title, author, genre, reason)
  values (kid, n, trim(p_title), left(trim(coalesce(p_author, '')), 40), p_genre, trim(p_reason));
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.kid_claim_grants(p_token text, p_ids uuid[])
returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare kid uuid := public._sess(p_token, 'kid');
begin
  update public.grants set claimed = true where kid_id = kid and id = any(p_ids);
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.kid_change_pin(p_token text, p_old text, p_new text)
returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare kid uuid := public._sess(p_token, 'kid'); h text;
begin
  if p_new !~ '^[0-9]{4}$' then return jsonb_build_object('error', 'PIN_FORMAT'); end if;
  select pin_hash into h from public.kids where id = kid;
  if h <> extensions.crypt(p_old, h) then return jsonb_build_object('error', 'BAD_PIN'); end if;
  update public.kids set pin_hash = extensions.crypt(p_new, extensions.gen_salt('bf')) where id = kid;
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.kid_logout(p_token text)
returns jsonb language sql security definer set search_path = public, extensions as $$
  delete from public.sessions where token = p_token and kind = 'kid';
  select jsonb_build_object('ok', true);
$$;

-- ---------- 관리자용 ----------
create or replace function public.admin_login(p_pw text)
returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare c public.app_config; t text; first boolean := false;
begin
  select * into c from public.app_config where id = 1;
  if c.admin_locked_until is not null and c.admin_locked_until > now() then return jsonb_build_object('error', 'LOCKED'); end if;
  if c.admin_hash is null then
    if length(coalesce(p_pw, '')) < 8 then return jsonb_build_object('error', 'SHORT'); end if;
    update public.app_config set admin_hash = extensions.crypt(p_pw, extensions.gen_salt('bf')) where id = 1;
    first := true;
  elsif c.admin_hash <> extensions.crypt(coalesce(p_pw, ''), c.admin_hash) then
    update public.app_config set admin_failed = admin_failed + 1,
           admin_locked_until = case when admin_failed + 1 >= 5 then now() + interval '15 minutes' else null end
     where id = 1;
    perform pg_sleep(0.5);
    return jsonb_build_object('error', 'BAD_PW');
  end if;
  update public.app_config set admin_failed = 0, admin_locked_until = null where id = 1;
  delete from public.sessions where expires_at < now();
  t := public._new_token();
  insert into public.sessions (token, kind, expires_at) values (t, 'admin', now() + interval '12 hours');
  return jsonb_build_object('token', t, 'first', first);
end $$;

create or replace function public.admin_logout(p_token text)
returns jsonb language sql security definer set search_path = public, extensions as $$
  delete from public.sessions where token = p_token and kind = 'admin';
  select jsonb_build_object('ok', true);
$$;

create or replace function public.admin_all(p_token text)
returns jsonb language plpgsql security definer set search_path = public, extensions as $$
begin
  perform public._sess(p_token, 'admin');
  return jsonb_build_object(
    'kids', coalesce((select jsonb_agg(jsonb_build_object(
              'id', k.id, 'code', k.code, 'nick', k.nick, 'sample', k.sample,
              'has_pin', k.pin_hash is not null, 'locked', coalesce(k.locked_until > now(), false),
              'data', coalesce(s.data, '{}'::jsonb), 'version', coalesce(s.version, 1)) order by k.created_at)
            from public.kids k left join public.kid_state s on s.kid_id = k.id), '[]'::jsonb),
    'recs', coalesce((select jsonb_agg(jsonb_build_object(
              'id', r.id, 'uid', r.kid_id, 'nick', r.nick, 'title', r.title, 'author', r.author, 'genre', r.genre,
              'reason', r.reason, 'status', r.status,
              'created', to_char(r.created_at at time zone 'Asia/Seoul', 'YYYY-MM-DD')) order by r.created_at)
            from public.recs r), '[]'::jsonb),
    'shared', (select jsonb_object_agg(key, data) from public.shared));
end $$;

create or replace function public.admin_create_kid(p_token text, p_nick text, p_pin text default null,
                                                   p_sample boolean default false, p_data jsonb default null)
returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare c text; i uuid;
begin
  perform public._sess(p_token, 'admin');
  if length(trim(coalesce(p_nick, ''))) = 0 or length(p_nick) > 12 then return jsonb_build_object('error', 'NICK'); end if;
  if exists (select 1 from public.kids where nick = trim(p_nick)) then return jsonb_build_object('error', 'DUP_NICK'); end if;
  c := public._new_code();
  insert into public.kids (code, nick, sample, pin_hash)
  values (c, trim(p_nick), coalesce(p_sample, false),
          case when p_pin ~ '^[0-9]{4}$' then extensions.crypt(p_pin, extensions.gen_salt('bf')) end)
  returning id into i;
  insert into public.kid_state (kid_id, data) values (i, coalesce(p_data, '{}'::jsonb));
  return jsonb_build_object('id', i, 'code', c);
end $$;

create or replace function public.admin_kid(p_token text, p_id uuid, p_action text, p_value text default null)
returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare c text;
begin
  perform public._sess(p_token, 'admin');
  if p_action = 'reset_pin' then
    update public.kids set pin_hash = null, failed = 0, locked_until = null where id = p_id;
    delete from public.sessions where kid_id = p_id;
  elsif p_action = 'recode' then
    c := public._new_code();
    update public.kids set code = c where id = p_id;
    delete from public.sessions where kid_id = p_id;
    return jsonb_build_object('code', c);
  elsif p_action = 'nick' then
    if length(trim(coalesce(p_value, ''))) = 0 or length(p_value) > 12 then return jsonb_build_object('error', 'NICK'); end if;
    update public.kids set nick = trim(p_value) where id = p_id;
  elsif p_action = 'delete' then
    delete from public.kids where id = p_id;
  else
    return jsonb_build_object('error', 'ACTION');
  end if;
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.admin_set_state(p_token text, p_id uuid, p_data jsonb)
returns jsonb language plpgsql security definer set search_path = public, extensions as $$
begin
  perform public._sess(p_token, 'admin');
  update public.kid_state set data = p_data, version = version + 1, updated_at = now() where kid_id = p_id;
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.admin_set_shared(p_token text, p_key text, p_data jsonb)
returns jsonb language plpgsql security definer set search_path = public, extensions as $$
begin
  perform public._sess(p_token, 'admin');
  if p_key not in ('missions', 'goals', 'featured') then return jsonb_build_object('error', 'KEY'); end if;
  insert into public.shared (key, data) values (p_key, p_data)
  on conflict (key) do update set data = excluded.data;
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.admin_rec(p_token text, p_id uuid, p_status text)
returns jsonb language plpgsql security definer set search_path = public, extensions as $$
begin
  perform public._sess(p_token, 'admin');
  if p_status = 'delete' then delete from public.recs where id = p_id;
  elsif p_status in ('wait', 'ok', 'no') then update public.recs set status = p_status where id = p_id;
  else return jsonb_build_object('error', 'STATUS'); end if;
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.admin_grant(p_token text, p_kid uuid, p_key text, p_coins int, p_label text, p_msg text)
returns jsonb language plpgsql security definer set search_path = public, extensions as $$
begin
  perform public._sess(p_token, 'admin');
  if p_key is not null and exists (select 1 from public.grants where kid_id = p_kid and key = p_key) then
    return jsonb_build_object('ok', true, 'dup', true); end if;
  insert into public.grants (kid_id, key, coins, label, msg)
  values (p_kid, p_key, greatest(0, least(coalesce(p_coins, 0), 500)), p_label, p_msg);
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.admin_change_pw(p_token text, p_old text, p_new text)
returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare h text;
begin
  perform public._sess(p_token, 'admin');
  select admin_hash into h from public.app_config where id = 1;
  if h <> extensions.crypt(coalesce(p_old, ''), h) then return jsonb_build_object('error', 'BAD_PW'); end if;
  if length(coalesce(p_new, '')) < 8 then return jsonb_build_object('error', 'SHORT'); end if;
  update public.app_config set admin_hash = extensions.crypt(p_new, extensions.gen_salt('bf')) where id = 1;
  delete from public.sessions where kind = 'admin' and token <> p_token;
  return jsonb_build_object('ok', true);
end $$;

-- 백업 되살리기 / 모두 지우기 (어린이 비밀번호는 모두 초기화돼요)
create or replace function public.admin_import(p_token text, p_payload jsonb)
returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare k jsonb; r jsonb; i uuid; n int := 0;
begin
  perform public._sess(p_token, 'admin');
  delete from public.grants where true;
  delete from public.recs where true;
  delete from public.kids where true;
  for k in select * from jsonb_array_elements(coalesce(p_payload->'kids', '[]'::jsonb)) loop
    insert into public.kids (code, nick, sample)
    values (upper(k->>'code'), left(k->>'nick', 12), coalesce((k->>'sample')::boolean, false))
    returning id into i;
    insert into public.kid_state (kid_id, data) values (i, coalesce(k->'data', '{}'::jsonb));
    for r in select * from jsonb_array_elements(coalesce(k->'recs', '[]'::jsonb)) loop
      insert into public.recs (kid_id, nick, title, author, genre, reason, status)
      values (i, left(k->>'nick', 12), r->>'title', r->>'author', r->>'genre', r->>'reason', coalesce(r->>'status', 'wait'));
    end loop;
    n := n + 1;
  end loop;
  update public.shared set data = coalesce(p_payload->'shared'->'missions', '[]'::jsonb) where key = 'missions';
  update public.shared set data = coalesce(p_payload->'shared'->'goals', '{}'::jsonb) where key = 'goals';
  update public.shared set data = '[]'::jsonb where key = 'featured';
  return jsonb_build_object('ok', true, 'kids', n);
end $$;

-- ---------- 실행 권한 ----------
revoke execute on function public._sess(text, text), public._new_token(), public._new_code(),
                           public._kid_payload(uuid, text) from public, anon, authenticated;
grant execute on function
  public.kid_login(text, text), public.kid_session(text), public.kid_save(text, jsonb, int),
  public.kid_public(text, text), public.kid_add_rec(text, text, text, text, text),
  public.kid_claim_grants(text, uuid[]), public.kid_change_pin(text, text, text), public.kid_logout(text),
  public.admin_login(text), public.admin_logout(text), public.admin_all(text),
  public.admin_create_kid(text, text, text, boolean, jsonb), public.admin_kid(text, uuid, text, text),
  public.admin_set_state(text, uuid, jsonb), public.admin_set_shared(text, text, jsonb),
  public.admin_rec(text, uuid, text), public.admin_grant(text, uuid, text, int, text, text),
  public.admin_change_pw(text, text, text), public.admin_import(text, jsonb)
to anon, authenticated;

-- 끝! 'Success. No rows returned' 가 나오면 성공이에요.
