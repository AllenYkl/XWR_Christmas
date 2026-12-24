-- V2 is explicitly addressed to both recipients. Old letters have no owner key.
alter table public.christmas_wishes add column shared_with_owner boolean not null default false;
alter table christmas_private.sealed_letters add column owner_wrap text
  check (length(owner_wrap)=512 and owner_wrap ~ '^[A-Za-z0-9+/]+$');

create function christmas_private.post_shared(
  item uuid, salt text, proof text, body text, wrapped text, consent boolean
) returns integer language plpgsql security definer set search_path = ''
as $$
declare
  seq integer;
  existing boolean;
begin
  if consent is not true or item is null or salt is null or wrapped is null or
     length(wrapped)<>512 or wrapped !~ '^[A-Za-z0-9+/]+$' or body is null or length(body)<152 then
    raise exception 'shared_letter_required' using errcode='22023';
  end if;
  perform pg_advisory_xact_lock(241224,1);
  existing:=exists(select from public.christmas_wishes where id=item);
  seq:=christmas_private.post_letter(item,null,null,salt,proof,body);
  if existing then
    if not exists (
      select from christmas_private.sealed_letters s
      where s.wish_id=item and s.owner_wrap=wrapped and s.box=body
        and s.proof_hash=sha256(decode(proof,'base64'))
    ) then raise exception 'different_request' using errcode='PT409'; end if;
  else
    update christmas_private.sealed_letters set owner_wrap=wrapped where wish_id=item;
    update public.christmas_wishes set shared_with_owner=true where id=item;
  end if;
  return seq;
end;
$$;
create function public.send_shared_letter(
  p_id uuid,p_salt text,p_access text,p_box text,p_wrapped text,p_consent boolean
) returns integer language sql volatile security invoker set search_path = ''
as $$ select christmas_private.post_shared(p_id,p_salt,p_access,p_box,p_wrapped,p_consent) $$;

-- Only return the requested V2 message and its RSA-wrapped content key.
-- The first 60 bytes (80 base64 chars) are the password recipient's key wrap.
create function christmas_private.read_shared(item uuid,capability text)
returns jsonb language plpgsql stable security definer set search_path = ''
as $$
begin
  if capability is null or length(capability)<>64 or
     sha256(convert_to(capability,'UTF8'))<>decode('d2f0497e72d01409e7785063b25134aa5b20851531018036ee3f5ab3e0aa2576','hex') then
    raise exception 'unauthorized' using errcode='42501';
  end if;
  return coalesce((
    select jsonb_build_object('wrapped',s.owner_wrap,'box',substr(s.box,81))
    from christmas_private.sealed_letters s join public.christmas_wishes w on w.id=s.wish_id
    where s.wish_id=item and w.shared_with_owner and s.owner_wrap is not null
  ),jsonb_build_object('error','unavailable'));
end;
$$;
create function public.open_shared_letter(p_id uuid,p_capability text)
returns jsonb language sql stable security invoker set search_path = ''
as $$ select christmas_private.read_shared(p_id,p_capability) $$;

revoke all on function christmas_private.post_shared(uuid,text,text,text,text,boolean),
  christmas_private.read_shared(uuid,text),public.open_shared_letter(uuid,text),
  public.send_shared_letter(uuid,text,text,text,text,boolean) from public,anon,authenticated;
grant execute on function christmas_private.post_shared(uuid,text,text,text,text,boolean),
  christmas_private.read_shared(uuid,text),public.open_shared_letter(uuid,text),
  public.send_shared_letter(uuid,text,text,text,text,boolean) to anon,authenticated;
notify pgrst, 'reload schema';
