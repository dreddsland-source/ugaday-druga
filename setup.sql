-- «Угадай друга»: настройка базы Supabase.
-- Запуск: Supabase -> SQL Editor -> New query -> вставить весь файл -> Run.
-- ПЕРЕД запуском поменяй PIN организатора в строке с insert into game_admin (ниже).

-- 1. Таблица ответов
create table if not exists public.entries (
  id      uuid primary key default gen_random_uuid(),
  author  text not null check (char_length(author) between 1 and 60),
  kind    text not null check (kind in ('costume','facts','story','gift','weird')),
  ts      timestamptz not null default now(),
  text    text check (text is null or char_length(text) <= 3000),
  facts   text[] check (facts is null or array_length(facts, 1) = 4),
  photo   text,
  caption text check (caption is null or char_length(caption) <= 500)
);
alter table public.entries enable row level security;
revoke all on public.entries from anon, authenticated;
grant insert on public.entries to anon, authenticated;

-- Друзья могут только ДОБАВЛЯТЬ. Читать таблицу напрямую нельзя никому без PIN.
drop policy if exists "anon can insert" on public.entries;
create policy "anon can insert" on public.entries
  for insert to anon, authenticated with check (true);

-- 2. PIN организатора (хранится только в базе, не в коде сайта)
create table if not exists public.game_admin (pin text not null);
alter table public.game_admin enable row level security;   -- без политик: снаружи не читается
delete from public.game_admin;
insert into public.game_admin (pin) values ('7777777');   -- <-- твой PIN

create or replace function public._check_pin(p_pin text) returns void
language plpgsql security definer set search_path = public as $$
begin
  if not exists (select 1 from game_admin where pin = p_pin) then
    raise exception 'bad pin';
  end if;
end $$;

-- 3. Прогресс для режима #add: только имена и число заполненных раундов
create or replace function public.get_progress()
returns table(author text, rounds int)
language sql security definer set search_path = public as $$
  select author, count(distinct kind)::int from entries group by author order by author;
$$;

-- 4. Все ответы для режима #game (по PIN)
create or replace function public.get_entries(p_pin text)
returns setof public.entries
language plpgsql security definer set search_path = public as $$
begin
  perform _check_pin(p_pin);
  return query select * from entries order by ts;
end $$;

-- 5. Удаление (по PIN)
create or replace function public.delete_entry(p_pin text, p_id uuid)
returns void language plpgsql security definer set search_path = public as $$
begin
  perform _check_pin(p_pin);
  delete from entries where id = p_id;
end $$;

create or replace function public.delete_author(p_pin text, p_author text)
returns void language plpgsql security definer set search_path = public as $$
begin
  perform _check_pin(p_pin);
  delete from entries where author = p_author;
end $$;

revoke all on function public._check_pin(text) from public, anon, authenticated;
grant execute on function public.get_progress() to anon, authenticated;
grant execute on function public.get_entries(text) to anon, authenticated;
grant execute on function public.delete_entry(text, uuid) to anon, authenticated;
grant execute on function public.delete_author(text, text) to anon, authenticated;

-- 6. Хранилище фото: публичное чтение по прямой ссылке, загрузка только JPEG до 5 МБ,
-- список файлов снаружи не виден (имена случайные).
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('photos', 'photos', true, 5242880, array['image/jpeg'])
on conflict (id) do update set public = true, file_size_limit = 5242880, allowed_mime_types = array['image/jpeg'];

drop policy if exists "anon can upload photos" on storage.objects;
create policy "anon can upload photos" on storage.objects
  for insert to anon, authenticated with check (bucket_id = 'photos');
