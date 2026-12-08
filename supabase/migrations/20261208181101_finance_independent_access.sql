alter table public.wealth_profiles add column editor_id uuid references auth.users(id);
create index wealth_profiles_editor_id_idx on public.wealth_profiles(editor_id) where editor_id is not null;

create function wbb_private.finance_session_active() returns boolean
language sql stable security definer set search_path = ''
as $$
  select exists (
    select 1 from auth.sessions s
    where s.id = nullif(auth.jwt()->>'session_id', '')::uuid
      and s.user_id = auth.uid() and (s.not_after is null or s.not_after > now())
  );
$$;
revoke all on function wbb_private.finance_session_active() from public, anon, authenticated;
grant execute on function wbb_private.finance_session_active() to authenticated;

create policy finance_active_session on public.wealth_profiles as restrictive
  for all to authenticated using ((select wbb_private.finance_session_active()))
  with check ((select wbb_private.finance_session_active()));
alter policy wealth_read on public.wealth_profiles
  using ((select auth.uid()) in (owner_id, viewer_id, editor_id));

create function wbb_private.guard_finance_grants() returns trigger
language plpgsql set search_path = ''
as $$
begin
  if current_user in ('authenticated','anon') then
    if tg_op = 'INSERT' then
      if new.viewer_id is not null or new.editor_id is not null then
        raise exception 'Profile access is managed by an administrator.';
      end if;
    elsif (new.owner_id, new.viewer_id, new.editor_id) is distinct from
          (old.owner_id, old.viewer_id, old.editor_id) then
      raise exception 'Profile access is managed by an administrator.';
    end if;
  end if;
  return new;
end;
$$;
revoke all on function wbb_private.guard_finance_grants() from public, anon, authenticated;
create trigger guard_finance_grants before insert or update on public.wealth_profiles
  for each row execute function wbb_private.guard_finance_grants();

create function wbb_private.finance_save(profile_id uuid, expected_revision bigint, snapshot jsonb)
returns bigint language plpgsql security definer set search_path = ''
as $$
declare revision bigint;
begin
  if not wbb_private.finance_session_active() then raise exception 'Sign in again.'; end if;
  perform set_config('wbb.wealth_write','on',true);
  update public.wealth_profiles w set
    name=snapshot->>'name', rate=(snapshot->>'rate')::numeric, assets=snapshot->'assets',
    expenses=snapshot->'expenses', wealth_history=snapshot->'wealth_history'
  where w.id=profile_id and (select auth.uid()) in (w.owner_id,w.editor_id)
    and w.sync_revision=expected_revision
  returning sync_revision into revision;
  if revision is null then raise exception 'Profile is read-only or cloud data changed. Reload before saving again.'; end if;
  return revision;
end;
$$;
revoke all on function wbb_private.finance_save(uuid,bigint,jsonb) from public, anon, authenticated;
grant execute on function wbb_private.finance_save(uuid,bigint,jsonb) to authenticated;
create or replace function public.wbb_wealth_save(profile_id uuid, expected_revision bigint, snapshot jsonb)
returns bigint language sql security invoker set search_path = ''
as $$ select wbb_private.finance_save($1,$2,$3); $$;

-- Transfer continues to require ownership of every participating profile.
-- The private RPC also checks the session, before any idempotency or balance work.
create or replace function wbb_private.wbb_wealth_transfer(
  request_id uuid, transfer_id uuid, expected_version integer,
  previous_profiles uuid[], replacement jsonb, expected_revisions jsonb
) returns void
language plpgsql security definer set search_path = ''
as $$
declare
  uid uuid := auth.uid();
  key text := transfer_id::text;
  payload jsonb := jsonb_build_array(transfer_id, expected_version, previous_profiles, replacement, expected_revisions);
  prior_payload jsonb;
  source_id uuid := (replacement->>'fromProfile')::uuid;
  destination_id uuid := (replacement->>'toProfile')::uuid;
  transfer_amount numeric := (replacement->>'amount')::numeric;
  transfer_day date := (replacement->>'date')::date;
  transfer_currency text := replacement->>'currency';
  transfer_note text := coalesce(replacement->>'note', '');
  affected uuid[];
  profile public.wealth_profiles%rowtype;
  checked_profiles integer := 0;
  prior jsonb;
  next_entry jsonb;
  account jsonb;
  updated_assets jsonb;
  item record;
  balance_delta numeric;
  next_balance numeric;
  matched integer;
  today text := (now() at time zone 'Asia/Singapore')::date::text;
  snapshot_items jsonb;
  snapshot_net numeric;
  history jsonb;
begin
  if not wbb_private.finance_session_active() then raise exception 'Sign in again.'; end if;
  if uid is null or request_id is null or transfer_id is null
    or expected_version is null or expected_version < 0
    or cardinality(previous_profiles) is distinct from (case when expected_version = 0 then 0 else 2 end)
    or array_position(previous_profiles, null::uuid) is not null
    or (expected_version > 0 and previous_profiles[1] = previous_profiles[2])
    or (expected_version = 0 and (replacement is null or request_id <> transfer_id)) then
    raise exception 'Invalid transfer request.';
  end if;
  if replacement is not null and (
    source_id is null or destination_id is null or source_id = destination_id
    or nullif(replacement->>'fromAccount', '') is null or nullif(replacement->>'toAccount', '') is null
    or transfer_amount is null or transfer_amount <= 0 or transfer_amount >= 100000000000000
    or transfer_amount <> round(transfer_amount, 2)
    or transfer_day is null or transfer_day::text <> replacement->>'date' or transfer_day::text > today
    or transfer_currency is null or transfer_currency not in ('USD', 'SGD')
    or length(transfer_note) > 1000
  ) then
    raise exception 'Enter two accounts in the same currency, a valid amount and a valid date.';
  end if;

  -- The unique request key serializes retries, including after a response is lost.
  insert into wbb_private.wealth_transfer_operations values (uid, request_id, payload)
  on conflict do nothing;
  if not found then
    select op.payload into prior_payload from wbb_private.wealth_transfer_operations op
    where op.owner_id = uid and op.request_id = wbb_wealth_transfer.request_id;
    if prior_payload is distinct from payload then
      raise exception 'This request was already used. Reload Cash Flow.';
    end if;
    return;
  end if;

  select array_agg(distinct id) into affected
  from unnest(previous_profiles || array[source_id, destination_id]) as ids(id)
  where id is not null;

  -- Lock every involved profile in UUID order and validate all revisions before writing.
  for profile in
    select w.* from public.wealth_profiles w
    where w.owner_id = uid and w.id = any(affected) order by w.id for update
  loop
    checked_profiles := checked_profiles + 1;
    if profile.sync_revision is distinct from (expected_revisions->>profile.id::text)::bigint then
      raise exception 'Cloud data changed. Cancel and reload Cash Flow before trying again.';
    end if;
    prior := profile.wbb_transfers->key;
    if profile.id = any(previous_profiles) then
      if (prior->>'version')::integer is distinct from expected_version then
        raise exception 'This transfer changed. Cancel and reload Cash Flow.';
      end if;
    elsif prior is not null then
      raise exception 'This transfer already exists.';
    end if;
  end loop;
  if checked_profiles <> cardinality(affected) then
    raise exception 'You must own every profile involved in the transfer.';
  end if;

  perform set_config('wbb.wealth_write', 'on', true);
  for profile in select w.* from public.wealth_profiles w where w.id = any(affected)
  loop
    prior := profile.wbb_transfers->key;
    next_entry := null;
    if profile.id in (source_id, destination_id) then
      next_entry := jsonb_build_object(
        'id', transfer_id, 'version', expected_version + 1, 'currency', transfer_currency,
        'account', case when profile.id = source_id then replacement->>'fromAccount' else replacement->>'toAccount' end,
        'delta', case when profile.id = source_id then -transfer_amount else transfer_amount end,
        'date', transfer_day, 'note', transfer_note
      );
    end if;

    for item in
      select account_id, min(currency) as currency, sum(delta) as delta, count(distinct currency) as currencies
      from (values
        (prior->>'account', prior->>'currency', -(prior->>'delta')::numeric),
        (next_entry->>'account', next_entry->>'currency', (next_entry->>'delta')::numeric)
      ) as legs(account_id, currency, delta)
      where account_id is not null group by account_id
    loop
      select count(*), (jsonb_agg(a)->0) into matched, account
      from jsonb_array_elements(profile.assets) as a where a->>'historyId' = item.account_id;
      if matched <> 1 or account->>'type' is distinct from 'Asset'
        or account->>'currency' is distinct from item.currency or item.currencies <> 1
        or account->>'amount' is null then
        raise exception 'A transfer account is unavailable or its currency changed.';
      end if;
      balance_delta := item.delta;
      next_balance := (account->>'amount')::numeric + balance_delta;
      if balance_delta <> 0 and (next_balance < 0 or next_balance >= 100000000000000) then
        raise exception 'Insufficient balance or balance limit exceeded.';
      end if;
      if balance_delta <> 0 then
        select jsonb_agg(
          case when a->>'historyId' = item.account_id
            then a || jsonb_build_object('amount', next_balance, 'lastUpdated', now())
            else a end order by ord
        ) into updated_assets
        from jsonb_array_elements(profile.assets) with ordinality as assets(a, ord);
        profile.assets := updated_assets;
      end if;
      if next_entry->>'account' = item.account_id then
        next_entry := next_entry || jsonb_build_object('accountName', account->>'name');
      end if;
    end loop;

    select coalesce(jsonb_agg(jsonb_build_object(
      'id', a->>'historyId', 'name', a->>'name', 'type', a->>'type',
      'amount', (a->>'amount')::numeric, 'currency', a->>'currency'
    ) order by ord), '[]'::jsonb),
    coalesce(sum((a->>'amount')::numeric * case when a->>'type' = 'Liability' then -1 else 1 end
      * case when a->>'currency' = 'USD' then profile.rate else 1 end), 0)
    into snapshot_items, snapshot_net
    from jsonb_array_elements(profile.assets) with ordinality as assets(a, ord);

    select jsonb_agg(entry order by entry->>'day') into history
    from (
      select entry from jsonb_array_elements(coalesce(profile.wealth_history, '[]'::jsonb)) as entry
      where entry->>'day' is distinct from today
      union all
      select jsonb_build_object('day', today, 'net', snapshot_net, 'items', snapshot_items, 'rate', profile.rate)
    ) snapshots;

    update public.wealth_profiles w set assets = profile.assets, wealth_history = history,
      wbb_transfers = (w.wbb_transfers - key) ||
        case when next_entry is null then '{}'::jsonb else jsonb_build_object(key, next_entry) end
    where w.id = profile.id and w.owner_id = uid;
  end loop;
end;
$$;


-- Only expose the fields shown in Cash Flow, scoped to a shared P&L target.
create function wbb_private.finance_shared_pnl() returns jsonb
language sql stable security definer set search_path = ''
as $$
  select jsonb_build_object('profile_id', target.id, 'entries', coalesce((
    select jsonb_agg(jsonb_build_object(
      'id', e->'id', 'amount', e->'amount', 'date', e->'date',
      'ticker', e->'ticker', 'category', e->'category', 'memo', e->'memo'
    ) order by ord)
    from jsonb_array_elements(coalesce(b.data->'entries','[]'::jsonb)) with ordinality as entries(e,ord)
  ),'[]'::jsonb))
  from public.bloom_user_data b
  cross join lateral (
    select p.id, p.viewer_id, p.editor_id
    from public.wealth_profiles p cross join lateral jsonb_array_elements(p.assets) a
    where p.owner_id=b.user_id and a->>'type'='Asset' and a->>'currency'='USD'
      and a->>'name' ~* '(ibkr|interactive brokers)' and coalesce(a->>'historyId','')<>''
    order by (lower(trim(p.name))='my wealth') desc, p.id,
      (a->>'name' ~* 'cash') desc, lower(a->>'name'), a->>'historyId'
    limit 1
  ) target
  where (select wbb_private.finance_session_active())
    and (select auth.uid()) in (target.viewer_id,target.editor_id)
  order by target.id
  limit 1;
$$;
revoke all on function wbb_private.finance_shared_pnl() from public, anon, authenticated;
grant execute on function wbb_private.finance_shared_pnl() to authenticated;
create function public.wbb_finance_shared_pnl() returns jsonb
language sql stable security invoker set search_path = ''
as $$ select wbb_private.finance_shared_pnl(); $$;
revoke all on function public.wbb_finance_shared_pnl() from public, anon, authenticated;
grant execute on function public.wbb_finance_shared_pnl() to authenticated;
