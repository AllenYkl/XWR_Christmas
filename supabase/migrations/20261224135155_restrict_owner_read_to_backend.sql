-- The operator uses an authenticated, read-only database connection locally.
-- Retire both web-facing capabilities, including access from older browser tabs.
revoke execute on function public.open_shared_letter(uuid,text),
  christmas_private.read_shared(uuid,text) from public,anon,authenticated;
drop function public.open_shared_letter(uuid,text);
drop function christmas_private.read_shared(uuid,text);
notify pgrst, 'reload schema';
