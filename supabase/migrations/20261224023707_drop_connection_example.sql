-- Only drop the single-purpose test table if it still contains just our example.
do $$
begin
  lock table public.todos in access exclusive mode;
  if (select count(*) from public.todos) <> 1
     or not exists(select 1 from public.todos where id=1 and title='Christmas connection verified') then
    raise exception 'Unexpected rows in todos. Stop before removing it.';
  end if;
  drop table public.todos;
end
$$;
