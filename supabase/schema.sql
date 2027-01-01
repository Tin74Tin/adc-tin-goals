-- Goal app: tables, who may see what, and the lock on committed goals.
create schema if not exists app;
revoke all on schema app from public;

create table public.members (
  id uuid primary key default gen_random_uuid(),
  name text not null check (char_length(btrim(name)) between 1 and 60),
  role text not null default 'agent' check (role in ('agent','director')),
  active boolean not null default true,
  user_id uuid unique references auth.users(id) on delete set null,
  created_at timestamptz not null default now()
);
-- One-time sign-in links. Only a hash is kept. No API access at all.
create table app.invites (
  token_hash text primary key,
  member_id uuid not null unique references public.members(id) on delete cascade,
  expires_at timestamptz not null
);
create table public.goals (
  member_id uuid primary key references public.members(id) on delete cascade,
  last numeric(12,2) not null default 0 check (last >= 0),
  last_cases int not null default 0 check (last_cases >= 0),
  fyc numeric(12,2) not null default 0 check (fyc >= 0),
  cases int not null default 0 check (cases >= 0),
  award text not null default 'None' check (char_length(award) <= 60), -- no longer used
  awards text[] not null default '{}' check (cardinality(awards) <= 20 and char_length(array_to_string(awards, ',')) <= 600),
  share_inc boolean not null default false,
  share_well boolean not null default false,
  committed date,
  locked_on date,
  bike text not null default 'Race car' check (char_length(bike) <= 30),
  seen int not null default 0
);
create table public.income (
  member_id uuid primary key references public.members(id) on delete cascade,
  goal numeric(12,2) not null default 0 check (goal >= 0),
  other numeric(12,2) not null default 0 check (other >= 0),
  avg numeric(12,2) not null default 0 check (avg >= 0),
  earned numeric(12,2) not null default 0 check (earned >= 0)
);
create table public.habits (
  member_id uuid primary key references public.members(id) on delete cascade,
  p_name text not null default 'Exercise' check (char_length(btrim(p_name)) between 1 and 40),
  p_times int not null default 3 check (p_times between 1 and 7),
  m_name text not null default 'No-work evening' check (char_length(btrim(m_name)) between 1 and 40),
  m_times int not null default 1 check (m_times between 1 and 7)
);
create table public.habit_log (
  member_id uuid not null references public.members(id) on delete cascade,
  week date not null check (extract(isodow from week) = 1),
  p int not null default 0 check (p between 0 and 7),
  m int not null default 0 check (m between 0 and 7),
  primary key (member_id, week)
);
create table public.courses (
  id uuid primary key default gen_random_uuid(),
  member_id uuid not null references public.members(id) on delete cascade,
  title text not null check (char_length(btrim(title)) between 1 and 80),
  due date,
  done boolean not null default false,
  created_at timestamptz not null default now()
);
create index courses_member on public.courses(member_id);
create table public.production (
  member_id uuid not null references public.members(id) on delete cascade,
  year int not null check (year between 2020 and 2100),
  month int not null check (month between 1 and 12),
  rp numeric(12,2) not null default 0,
  sp numeric(12,2) not null default 0,
  hs numeric(12,2) not null default 0,
  pa numeric(12,2) not null default 0,
  cs numeric(12,2) not null default 0,
  cases int not null default 0,
  primary key (member_id, year, month)
);
create table public.incentives (
  member_id uuid not null references public.members(id) on delete cascade,
  -- 'h' is any 3 activities completed for the year
  milestone text not null check (milestone in ('c1','q2','h','q3','ca','inc','q4','all')),
  given_on date not null default current_date,
  primary key (member_id, milestone)
);

-- Who is asking. These run with the owner's rights so that rules can look at members safely.
create function app.me() returns uuid language sql stable security definer set search_path = '' as
$$ select id from public.members where user_id = (select auth.uid()) and active $$;
create function app.is_director() returns boolean language sql stable security definer set search_path = '' as
$$ select exists (select 1 from public.members where user_id = (select auth.uid()) and active and role = 'director') $$;
create function app.shares(m uuid, what text) returns boolean language sql stable security definer set search_path = '' as
$$ select coalesce((select case what when 'income' then share_inc else share_well end from public.goals where member_id = m), false) $$;
create function app.locked(m uuid) returns boolean language sql stable security definer set search_path = '' as
$$ select coalesce((select committed is not null from public.goals where member_id = m), false) $$;
create function app.today() returns date language sql stable set search_path = '' as
$$ select (now() at time zone 'Asia/Singapore')::date $$;

-- A new agent starts with empty goals.
create function app.new_member() returns trigger language plpgsql security definer set search_path = '' as $$
begin
  if new.role = 'agent' then
    insert into public.goals(member_id) values (new.id);
    insert into public.income(member_id) values (new.id);
    insert into public.habits(member_id) values (new.id);
  end if;
  return new;
end $$;
create trigger new_member after insert on public.members for each row execute function app.new_member();

-- Committed goals can't be changed by anyone signed in, the director included.
create function app.guard_goals() returns trigger language plpgsql security definer set search_path = '' as $$
begin
  if (select auth.uid()) is null then return new; end if;
  new.member_id := old.member_id;
  if old.committed is not null then
    if (new.last, new.last_cases, new.fyc, new.cases, new.awards, new.committed, new.locked_on)
       is distinct from (old.last, old.last_cases, old.fyc, old.cases, old.awards, old.committed, old.locked_on) then
      raise exception 'These goals are locked and cannot be changed.' using errcode = 'P0001';
    end if;
  elsif new.committed is not null then
    if new.fyc <= 0 or new.cases <= 0
       or not exists (select 1 from public.courses c where c.member_id = new.member_id)
       or not exists (select 1 from public.income i where i.member_id = new.member_id and i.goal > 0) then
      raise exception 'Set every goal before you commit.' using errcode = 'P0001';
    end if;
    new.locked_on := app.today();
    new.committed := date_trunc('week', app.today())::date;
    new.seen := 0;
  else
    new.locked_on := null;
  end if;
  return new;
end $$;
create trigger guard_goals before update on public.goals for each row execute function app.guard_goals();

create function app.guard_income() returns trigger language plpgsql security definer set search_path = '' as $$
begin
  if (select auth.uid()) is null then return new; end if;
  new.member_id := old.member_id;
  if app.locked(old.member_id) and (new.goal, new.other, new.avg) is distinct from (old.goal, old.other, old.avg) then
    raise exception 'These goals are locked and cannot be changed.' using errcode = 'P0001';
  end if;
  return new;
end $$;
create trigger guard_income before update on public.income for each row execute function app.guard_income();

create function app.guard_habits() returns trigger language plpgsql security definer set search_path = '' as $$
begin
  if (select auth.uid()) is null then return new; end if;
  new.member_id := old.member_id;
  if app.locked(old.member_id) and new is distinct from old then
    raise exception 'These goals are locked and cannot be changed.' using errcode = 'P0001';
  end if;
  return new;
end $$;
create trigger guard_habits before update on public.habits for each row execute function app.guard_habits();

create function app.guard_courses() returns trigger language plpgsql security definer set search_path = '' as $$
begin
  if (select auth.uid()) is null then return coalesce(new, old); end if;
  if app.locked(coalesce(old.member_id, new.member_id)) then
    if tg_op <> 'UPDATE' or (new.id, new.member_id, new.title, new.due, new.created_at)
       is distinct from (old.id, old.member_id, old.title, old.due, old.created_at) then
      raise exception 'These goals are locked and cannot be changed.' using errcode = 'P0001';
    end if;
  end if;
  return coalesce(new, old);
end $$;
create trigger guard_courses before insert or update or delete on public.courses for each row execute function app.guard_courses();

-- Rules on every table: nothing is visible unless a rule below allows it.
alter table public.members enable row level security;
alter table public.goals enable row level security;
alter table public.income enable row level security;
alter table public.habits enable row level security;
alter table public.habit_log enable row level security;
alter table public.courses enable row level security;
alter table public.production enable row level security;
alter table public.incentives enable row level security;
alter table app.invites enable row level security;

create policy read on public.members for select to authenticated using (id = (select app.me()) or (select app.is_director()));
create policy add on public.members for insert to authenticated with check ((select app.is_director()) and role = 'agent' and user_id is null);
create policy edit on public.members for update to authenticated using ((select app.is_director()) and role = 'agent') with check (role = 'agent');

create policy read on public.goals for select to authenticated using (member_id = (select app.me()) or (select app.is_director()));
create policy edit on public.goals for update to authenticated using (member_id = (select app.me())) with check (member_id = (select app.me()));

create policy read on public.income for select to authenticated using (member_id = (select app.me()) or ((select app.is_director()) and app.shares(member_id, 'income')));
create policy edit on public.income for update to authenticated using (member_id = (select app.me())) with check (member_id = (select app.me()));

create policy read on public.habits for select to authenticated using (member_id = (select app.me()) or ((select app.is_director()) and app.shares(member_id, 'habits')));
create policy edit on public.habits for update to authenticated using (member_id = (select app.me())) with check (member_id = (select app.me()));

create policy read on public.habit_log for select to authenticated using (member_id = (select app.me()) or ((select app.is_director()) and app.shares(member_id, 'habits')));
create policy add on public.habit_log for insert to authenticated with check (member_id = (select app.me()) and week between app.today() - 13 and app.today());
create policy edit on public.habit_log for update to authenticated using (member_id = (select app.me()) and week between app.today() - 13 and app.today()) with check (member_id = (select app.me()) and week between app.today() - 13 and app.today());

create policy read on public.courses for select to authenticated using (member_id = (select app.me()) or (select app.is_director()));
create policy add on public.courses for insert to authenticated with check (member_id = (select app.me()));
create policy edit on public.courses for update to authenticated using (member_id = (select app.me())) with check (member_id = (select app.me()));
create policy remove on public.courses for delete to authenticated using (member_id = (select app.me()));

create policy read on public.production for select to authenticated using (member_id = (select app.me()) or (select app.is_director()));
create policy add on public.production for insert to authenticated with check ((select app.is_director()));
create policy edit on public.production for update to authenticated using ((select app.is_director())) with check ((select app.is_director()));
create policy remove on public.production for delete to authenticated using ((select app.is_director()));

create policy read on public.incentives for select to authenticated using (member_id = (select app.me()) or (select app.is_director()));
create policy add on public.incentives for insert to authenticated with check ((select app.is_director()));
create policy remove on public.incentives for delete to authenticated using ((select app.is_director()));

-- Only signed-in people may reach the tables, and only for what the app does.
revoke all on all tables in schema public from anon, authenticated;
grant usage on schema public to authenticated, service_role;
grant select on public.members, public.goals, public.income, public.habits, public.habit_log, public.courses, public.production, public.incentives to authenticated;
grant insert (name) on public.members to authenticated;
grant update (name, active) on public.members to authenticated;
grant update on public.goals, public.income, public.habits to authenticated;
grant insert, update on public.habit_log to authenticated;
grant insert, update, delete on public.courses, public.production to authenticated;
grant insert, delete on public.incentives to authenticated;
grant all on all tables in schema public to service_role;
grant usage on schema app to authenticated;
revoke all on all functions in schema app from public;
grant execute on function app.me(), app.is_director(), app.shares(uuid, text), app.today() to authenticated;

-- The director makes a one-time link for an agent. It works once, for 7 days.
create function app.make_invite(m uuid) returns text language plpgsql security definer set search_path = '' as $$
declare t text := replace(gen_random_uuid()::text || gen_random_uuid()::text, '-', '');
begin
  insert into app.invites values (encode(sha256(convert_to(t, 'UTF8')), 'hex'), m, now() + interval '7 days')
  on conflict (member_id) do update set token_hash = excluded.token_hash, expires_at = excluded.expires_at;
  return t;
end $$;
revoke all on function app.make_invite(uuid) from public;
create function public.create_invite(m uuid) returns text language plpgsql security definer set search_path = '' as $$
begin
  if not app.is_director() or not exists (select 1 from public.members where id = m and role = 'agent' and active) then
    raise exception 'Only the director can do this.' using errcode = '42501';
  end if;
  return app.make_invite(m);
end $$;
revoke all on function public.create_invite(uuid) from public, anon;
grant execute on function public.create_invite(uuid) to authenticated;

-- Used only by the join function on the server.
create function public.invite_member(t text) returns table (member_id uuid, user_id uuid, name text) language sql stable security definer set search_path = '' as $$
  select m.id, m.user_id, m.name from app.invites i join public.members m on m.id = i.member_id
  where i.token_hash = encode(sha256(convert_to(t, 'UTF8')), 'hex') and i.expires_at > now() and m.active $$;
create function public.use_invite(t text, u uuid) returns boolean language plpgsql security definer set search_path = '' as $$
declare m uuid;
begin
  delete from app.invites where token_hash = encode(sha256(convert_to(t, 'UTF8')), 'hex') and expires_at > now() returning member_id into m;
  if m is null then return false; end if;
  update public.members set user_id = u where id = m;
  -- a new password ends every earlier sign-in
  delete from auth.sessions where user_id = u;
  return true;
end $$;
revoke all on function public.invite_member(text), public.use_invite(text, uuid) from public, anon, authenticated;
grant execute on function public.invite_member(text), public.use_invite(text, uuid) to service_role;

-- Activity goals: chosen in goals.activities (locks with the rest), counted in activity_log.
alter table public.goals add column activities text[] not null default '{}' check (cardinality(activities) <= 20 and char_length(array_to_string(activities, ',')) <= 400);
create table public.activity_log (
  member_id uuid not null references public.members(id) on delete cascade,
  activity text not null check (char_length(activity) between 1 and 20),
  period date not null, -- a Monday, the 1st of a month, or 1 January
  n int not null default 0 check (n between 0 and 99),
  primary key (member_id, activity, period)
);
alter table public.activity_log enable row level security;
create function app.open_period(d date) returns boolean language sql stable set search_path = '' as
$$ select (extract(isodow from d) = 1 and d between app.today() - 13 and app.today())
  or d in (date_trunc('month', app.today())::date, date_trunc('month', app.today() - interval '1 month')::date,
    date_trunc('year', app.today())::date, date_trunc('year', app.today() + interval '1 year')::date) $$;
revoke all on function app.open_period(date) from public;
grant execute on function app.open_period(date) to authenticated;
create policy read on public.activity_log for select to authenticated using (member_id = (select app.me()) or (select app.is_director()));
create policy add on public.activity_log for insert to authenticated with check (member_id = (select app.me()) and app.open_period(period));
create policy edit on public.activity_log for update to authenticated using (member_id = (select app.me()) and app.open_period(period)) with check (member_id = (select app.me()) and app.open_period(period));
revoke all on public.activity_log from anon, authenticated;
grant select, insert, update on public.activity_log to authenticated;
grant all on public.activity_log to service_role;
create or replace function app.guard_goals() returns trigger language plpgsql security definer set search_path = '' as $$
begin
  if (select auth.uid()) is null then return new; end if;
  new.member_id := old.member_id;
  if old.committed is not null then
    if (new.last, new.last_cases, new.fyc, new.cases, new.awards, new.activities, new.committed, new.locked_on)
       is distinct from (old.last, old.last_cases, old.fyc, old.cases, old.awards, old.activities, old.committed, old.locked_on) then
      raise exception 'These goals are locked and cannot be changed.' using errcode = 'P0001';
    end if;
  elsif new.committed is not null then
    if new.fyc <= 0 or new.cases <= 0 or cardinality(new.activities) = 0
       or not exists (select 1 from public.courses c where c.member_id = new.member_id)
       or not exists (select 1 from public.income i where i.member_id = new.member_id and i.goal > 0) then
      raise exception 'Set every goal before you commit.' using errcode = 'P0001';
    end if;
    new.locked_on := app.today();
    new.committed := date_trunc('week', app.today())::date;
    new.seen := 0;
  else
    new.locked_on := null;
  end if;
  return new;
end $$;

-- "Other": one activity in the agent's own words. At least 3 activities are needed to commit.
alter table public.goals
  add column other_name text not null default '' check (char_length(other_name) <= 80),
  add column other_every text not null default 'week' check (other_every in ('week','month','year')),
  add column other_min int not null default 1 check (other_min between 1 and 20);
create or replace function app.guard_goals() returns trigger language plpgsql security definer set search_path = '' as $$
begin
  if (select auth.uid()) is null then return new; end if;
  new.member_id := old.member_id;
  if old.committed is not null then
    if (new.last, new.last_cases, new.fyc, new.cases, new.awards, new.activities, new.other_name, new.other_every, new.other_min, new.committed, new.locked_on)
       is distinct from (old.last, old.last_cases, old.fyc, old.cases, old.awards, old.activities, old.other_name, old.other_every, old.other_min, old.committed, old.locked_on) then
      raise exception 'These goals are locked and cannot be changed.' using errcode = 'P0001';
    end if;
  elsif new.committed is not null then
    if new.fyc <= 0 or new.cases <= 0 or cardinality(new.activities) < 3
       or not exists (select 1 from public.courses c where c.member_id = new.member_id)
       or not exists (select 1 from public.income i where i.member_id = new.member_id and i.goal > 0) then
      raise exception 'Set every goal before you commit.' using errcode = 'P0001';
    end if;
    new.locked_on := app.today();
    new.committed := date_trunc('week', app.today())::date;
    new.seen := 0;
  else
    new.locked_on := null;
  end if;
  return new;
end $$;

-- Quick log: one row per thing done, in place of activity_log's plain counts. Numbers only, never client details.
create table public.activity_entries (
  id uuid primary key default gen_random_uuid(),
  member_id uuid not null references public.members(id) on delete cascade,
  activity text not null check (char_length(activity) between 1 and 20),
  on_date date not null,
  n int not null default 1 check (n between 1 and 999), -- what counts towards the goal
  x int not null default 0 check (x between 0 and 9999),
  y int not null default 0 check (y between 0 and 9999),
  z int not null default 0 check (z between 0 and 9999),
  note text not null default '' check (char_length(note) <= 80),
  created_at timestamptz not null default now()
);
create index activity_entries_member on public.activity_entries(member_id, on_date);
alter table public.activity_entries enable row level security;
create policy read on public.activity_entries for select to authenticated using (member_id = (select app.me()) or (select app.is_director()));
create policy add on public.activity_entries for insert to authenticated with check (member_id = (select app.me()) and on_date between app.today() - 31 and app.today());
create policy edit on public.activity_entries for update to authenticated using (member_id = (select app.me()) and on_date between app.today() - 31 and app.today()) with check (member_id = (select app.me()) and on_date between app.today() - 31 and app.today());
create policy remove on public.activity_entries for delete to authenticated using (member_id = (select app.me()) and on_date between app.today() - 31 and app.today());
revoke all on public.activity_entries from anon, authenticated;
grant select, insert, update, delete on public.activity_entries to authenticated;
grant all on public.activity_entries to service_role;
-- 'a2' is any 2 activities completed for the year
alter table public.incentives drop constraint incentives_milestone_check;
alter table public.incentives add constraint incentives_milestone_check check (milestone in ('c1','q2','h','q3','ca','inc','q4','a2','all'));
-- Renewals and other pay: empty means not entered yet, 0 means none. It can be filled in once after the goals are set.
alter table public.income alter column other drop default, alter column other drop not null;
update public.income set other = null where other = 0;
create or replace function app.guard_income() returns trigger language plpgsql security definer set search_path = '' as $$
begin
  if (select auth.uid()) is null then return new; end if;
  new.member_id := old.member_id;
  if app.locked(old.member_id) and ((new.goal, new.avg) is distinct from (old.goal, old.avg) or (old.other is not null and new.other is distinct from old.other)) then
    raise exception 'These goals are locked and cannot be changed.' using errcode = 'P0001';
  end if;
  return new;
end $$;
-- Contract year for the Career Benefit targets, set by the director. '3' means years 3 and 4, '5' means 5 and 6, '7' means 7 onwards, 'fsm' a new FSM.
alter table public.members add column career text check (career in ('1','2','3','5','7','fsm'));
grant update (career) on public.members to authenticated;
-- Q1 Consistency Challenge: district FYC each month from Life RP, Life SP, HealthShield and PA. Everyone sees only the totals.
-- in_district is false for made-up agents and for the director's own sales.
alter table public.members add column in_district boolean not null default true;
update public.members set in_district = false where name like '%(sample)' or name = 'Tin';
-- A total the director types during the month. Empty means: add up the monthly figures instead.
create table public.district_totals (
  year int not null check (year between 2020 and 2100),
  month int not null check (month between 1 and 12),
  total numeric(12,2),
  updated_on date not null default app.today(),
  primary key (year, month)
);
alter table public.district_totals enable row level security;
create policy read on public.district_totals for select to authenticated using ((select app.me()) is not null);
create policy add on public.district_totals for insert to authenticated with check ((select app.is_director()));
create policy edit on public.district_totals for update to authenticated using ((select app.is_director())) with check ((select app.is_director()));
revoke all on public.district_totals from anon, authenticated;
grant select, insert, update on public.district_totals to authenticated;
grant all on public.district_totals to service_role;
create function public.district_months(y int) returns jsonb language sql stable security definer set search_path = '' as
$$ select case when (select app.me()) is null then '{}'::jsonb else coalesce((select jsonb_object_agg(s.month, s.t) from
  (select p.month, sum(p.rp + p.sp + p.hs + p.pa) t from public.production p join public.members m on m.id = p.member_id
   where p.year = y and p.month <= 3 and m.in_district group by p.month) s), '{}'::jsonb) end $$;
revoke all on function public.district_months(int) from public, anon;
grant execute on function public.district_months(int) to authenticated;
-- GI is kept for last year only: it raises the starting point for the new goal. It is never counted in this year's FYC or the charts.
alter table public.production add column gi numeric(12,2) not null default 0;
-- True once the agent has saved their own body and mind habits, so the setup steps can tick it. Until then the names are only suggestions.
alter table public.habits add column chosen boolean not null default false;
update public.habits set chosen = true where member_id in (select member_id from public.goals where committed is not null) or p_name <> 'Exercise' or m_name <> 'No-work evening';
-- Full-year sales from AIA, for the director only. FYC includes GI and CS, as AIA reports it.
-- who: a member's id, 'own' (the director's own sales), 'left' (people who have left) or 'total' (AIA's district total).
-- An empty fyc means the person sold that year but the figure is not listed on its own.
create table public.sales_history (
  year int not null check (year between 2020 and 2100),
  who text not null check (who in ('own','left','total') or who ~ '^[0-9a-f-]{36}$'),
  fyc numeric(12,2),
  primary key (year, who)
);
alter table public.sales_history enable row level security;
create policy read on public.sales_history for select to authenticated using ((select app.is_director()));
revoke all on public.sales_history from anon, authenticated;
grant select on public.sales_history to authenticated;
grant all on public.sales_history to service_role;
