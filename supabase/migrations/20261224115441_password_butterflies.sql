-- Only the public description of a locked butterfly participates in Realtime.
-- Existing rows have two NULLs and remain readable without a password.
create schema christmas_private;
revoke all on schema christmas_private from public, anon, authenticated;
grant usage on schema christmas_private to anon, authenticated;
create sequence christmas_private.letter_numbers as integer;
revoke all on sequence christmas_private.letter_numbers from public, anon, authenticated;

alter table public.christmas_wishes
  add column lock_no integer unique,
  add column lock_salt text,
  add constraint locked_placeholder check (
    (lock_no is null and lock_salt is null) or
    (lock_no is not null and lock_no > 0 and lock_salt is not null and
     lock_salt ~ '^[A-Za-z0-9+/]{22}==$' and message = '🔒 密码祝福' and signature = '')
  );

create table christmas_private.sealed_letters (
  wish_id uuid primary key references public.christmas_wishes(id) on delete cascade,
  box text not null check (length(box) between 60 and 3072),
  proof_hash bytea not null check (octet_length(proof_hash)=32),
  failures integer not null default 0,
  window_start timestamptz
);
alter table christmas_private.sealed_letters enable row level security;
revoke all on christmas_private.sealed_letters from public, anon, authenticated;

-- Only these two narrow, fixed-search-path operations can touch the protected records.
create function christmas_private.post_letter(
  item uuid, msg text, signer text, salt text, proof text, envelope text
) returns integer
language plpgsql security definer set search_path = ''
as $$
declare
  seq integer;
  prev public.christmas_wishes%rowtype;
  is_locked boolean := salt is not null;
begin
  if item is null then raise exception 'invalid_id' using errcode='22023'; end if;
  if is_locked then
    if salt !~ '^[A-Za-z0-9+/]{22}==$' or proof is null or proof !~ '^[A-Za-z0-9+/]{43}=$'
      or envelope is null or char_length(envelope) not between 60 and 3072
      or envelope !~ '^[A-Za-z0-9+/]+={0,2}$' or char_length(envelope)%4 <> 0 then
      raise exception 'invalid_envelope' using errcode='22023';
    end if;
    msg:='🔒 密码祝福';
    signer:='';
  else
    msg:=regexp_replace(msg, '^[[:space:]]+|[[:space:]]+$', '', 'g');
    signer:=btrim(coalesce(signer,''));
    if msg is null or char_length(msg) not between 1 and 240 or
       char_length(signer)>20 or signer ~ '[[:cntrl:]]' or proof is not null or envelope is not null then
      raise exception 'invalid_wish' using errcode='22023';
    end if;
  end if;
  perform pg_advisory_xact_lock(241224,1);
  select * into prev from public.christmas_wishes where id=item;
  if found then
    -- Retries never replace the original contents. The response only confirms public metadata.
    if prev.lock_salt is distinct from salt or prev.message<>msg or prev.signature<>signer then
      raise exception 'different_request' using errcode='PT409';
    end if;
    return coalesce(prev.lock_no,0);
  end if;
  if (select count(*) from public.christmas_wishes where created_at >= now()-interval '1 minute') >= 120 then
    raise exception 'slow_down' using errcode='PT429';
  end if;
  if is_locked then seq:=nextval('christmas_private.letter_numbers'); end if;
  insert into public.christmas_wishes (id,message,signature,lock_no,lock_salt)
    values (item,msg,signer,seq,salt);
  if is_locked then
    insert into christmas_private.sealed_letters (wish_id,box,proof_hash)
      values (item,envelope,sha256(decode(proof,'base64')));
  end if;
  return coalesce(seq,0);
end;
$$;

create function christmas_private.read_letter(item uuid, proof text)
returns jsonb language plpgsql security definer set search_path = ''
as $$
declare
  letter christmas_private.sealed_letters%rowtype;
  now_at timestamptz := clock_timestamp();
begin
  if proof is null or proof !~ '^[A-Za-z0-9+/]{43}=$' then
    return jsonb_build_object('error','denied');
  end if;
  select * into letter from christmas_private.sealed_letters where wish_id=item for update;
  if not found then return jsonb_build_object('error','unavailable'); end if;
  if letter.window_start is null or now_at >= letter.window_start + interval '60 seconds' then
    letter.window_start:=now_at;
    letter.failures:=0;
  end if;
  if letter.failures>=6 then
    return jsonb_build_object('error','wait','seconds',
        greatest(1,ceil(extract(epoch from (letter.window_start + interval '60 seconds' - now_at)))::integer));
  end if;
  if sha256(decode(proof,'base64')) <> letter.proof_hash then
    update christmas_private.sealed_letters set failures=letter.failures+1,
      window_start=letter.window_start where wish_id=item;
    return jsonb_build_object('error','denied');
  end if;
  if letter.failures>0 then
    update christmas_private.sealed_letters set failures=0,window_start=null where wish_id=item;
  end if;
  return jsonb_build_object('box',letter.box);
end;
$$;

-- Old public clients can still post, but can no longer route notes to the previous inbox.
create or replace function public.send_christmas_wish(
  p_id uuid, p_message text, p_signature text, p_public boolean
) returns boolean language plpgsql security invoker set search_path = ''
as $$
begin
  if p_public is not true then raise exception 'refresh_page' using errcode='22023'; end if;
  return christmas_private.post_letter(p_id,p_message,p_signature,null,null,null)=0;
end;
$$;
create function public.seal_christmas_wish(p_id uuid,p_salt text,p_access text,p_box text)
returns integer language plpgsql security invoker set search_path = ''
as $$
begin
  if p_salt is null then raise exception 'missing_salt' using errcode='22023'; end if;
  return christmas_private.post_letter(p_id,null,null,p_salt,p_access,p_box);
end;
$$;
create function public.open_christmas_wish(p_id uuid,p_access text)
returns jsonb language sql volatile security invoker set search_path = ''
as $$ select christmas_private.read_letter(p_id,p_access) $$;

revoke all on all functions in schema christmas_private from public, anon, authenticated;
grant execute on all functions in schema christmas_private to anon, authenticated;
revoke all on function public.send_christmas_wish(uuid,text,text,boolean),
  public.seal_christmas_wish(uuid,text,text,text),public.open_christmas_wish(uuid,text)
  from public, anon, authenticated;
grant execute on function public.send_christmas_wish(uuid,text,text,boolean),
  public.seal_christmas_wish(uuid,text,text,text),public.open_christmas_wish(uuid,text)
  to anon, authenticated;
