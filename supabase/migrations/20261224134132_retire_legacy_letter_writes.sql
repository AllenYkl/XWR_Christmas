-- Keep the old read path intact. Older tabs must reload and ask for consent.
revoke execute on function public.seal_christmas_wish(uuid,text,text,text),
  christmas_private.post_letter(uuid,text,text,text,text,text) from public,anon,authenticated;

create function christmas_private.post_public(item uuid,msg text,signer text)
returns boolean language plpgsql security definer set search_path = ''
as $$
begin
  perform christmas_private.post_letter(item,msg,signer,null,null,null);
  return true;
end;
$$;
revoke all on function christmas_private.post_public(uuid,text,text) from public,anon,authenticated;
grant execute on function christmas_private.post_public(uuid,text,text) to anon,authenticated;
create or replace function public.send_christmas_wish(
  p_id uuid,p_message text,p_signature text,p_public boolean
) returns boolean language plpgsql security invoker set search_path = ''
as $$
begin
  if p_public is not true then raise exception 'refresh_page' using errcode='22023'; end if;
  return christmas_private.post_public(p_id,p_message,p_signature);
end;
$$;
notify pgrst, 'reload schema';
