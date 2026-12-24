create table public.todos (
  id bigint generated always as identity primary key,
  title text not null
);
alter table public.todos enable row level security;
revoke all on table public.todos from public, anon, authenticated;
grant select on public.todos to anon, authenticated;
create policy "Read connection example" on public.todos
  for select to anon, authenticated using (true);
insert into public.todos (title) values ('Christmas connection verified');
