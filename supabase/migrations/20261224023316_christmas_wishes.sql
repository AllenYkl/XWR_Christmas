-- The public tree and the owner's inbox never share a Realtime publication.
create table public.christmas_wishes (
  id uuid primary key,
  created_at timestamptz not null default now(),
  message text not null check (char_length(message) between 1 and 240),
  signature text not null default '' check (char_length(signature) <= 20)
);
create table public.christmas_inbox (
  id uuid primary key,
  created_at timestamptz not null default now(),
  message text not null check (char_length(message) between 1 and 240),
  signature text not null default '' check (char_length(signature) <= 20)
);
create index christmas_wishes_time on public.christmas_wishes (created_at desc, id desc);
create index christmas_inbox_time on public.christmas_inbox (created_at desc, id desc);

alter table public.christmas_wishes enable row level security;
alter table public.christmas_inbox enable row level security;
revoke all on table public.christmas_wishes, public.christmas_inbox from public, anon, authenticated;
grant select on public.christmas_wishes to anon, authenticated;
create policy "Read the public tree" on public.christmas_wishes
  for select to anon, authenticated using (true);
-- The dashboard's privileged project administrators manage the inbox.
-- No client role or Realtime subscriber has inbox read access.

create function public.send_christmas_wish(
  p_id uuid, p_message text, p_signature text, p_public boolean
) returns boolean
language plpgsql security definer set search_path = ''
as $$
declare
  body text := regexp_replace(p_message, '^[[:space:]]+|[[:space:]]+$', '', 'g');
  author_name text := btrim(coalesce(p_signature, ''));
  recent integer;
begin
  if p_id is null or p_public is null or body is null or char_length(body) not between 1 and 240
    or char_length(author_name) > 20 or author_name ~ '[[:cntrl:]]' then
    raise exception 'invalid_wish' using errcode = '22023';
  end if;
  -- One global burst limit without storing IP addresses or browser fingerprints.
  perform pg_advisory_xact_lock(241224, 1);
  select count(*) into recent from (
    select 1 from public.christmas_wishes where created_at >= now() - interval '1 minute'
    union all
    select 1 from public.christmas_inbox where created_at >= now() - interval '1 minute'
  ) as entries;
  if recent >= 120 then
    raise exception 'slow_down' using errcode = 'PT429';
  end if;
  -- A retry sends the same random ID. Never return existing rows to the caller.
  if p_public then
    insert into public.christmas_wishes(id, message, signature) values (p_id, body, author_name)
      on conflict (id) do nothing;
  else
    insert into public.christmas_inbox(id, message, signature) values (p_id, body, author_name)
      on conflict (id) do nothing;
  end if;
  return true;
end;
$$;
revoke all on function public.send_christmas_wish(uuid, text, text, boolean) from public, anon, authenticated;
grant execute on function public.send_christmas_wish(uuid, text, text, boolean) to anon, authenticated;
alter publication supabase_realtime add table public.christmas_wishes;
