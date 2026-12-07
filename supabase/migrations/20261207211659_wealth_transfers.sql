alter table public.wealth_profiles
  add column wbb_transfers jsonb not null default '{}'::jsonb;

create schema if not exists wbb_private;
revoke all on schema wbb_private from public, anon, authenticated;

create table wbb_private.wealth_transfer_operations (
  owner_id uuid not null,
  request_id uuid not null,
  payload jsonb not null,
  primary key (owner_id, request_id)
);
alter table wbb_private.wealth_transfer_operations enable row level security;

create function wbb_private.guard_wealth_transfers() returns trigger
language plpgsql set search_path = ''
as $$
begin
  if tg_op = 'DELETE' then
    if old.wbb_transfers <> '{}'::jsonb then
      raise exception 'Reverse active transfers before deleting this profile.';
    end if;
    return old;
  end if;
  if current_user <> 'postgres' and (
    (tg_op = 'INSERT' and new.wbb_transfers <> '{}'::jsonb)
    or (tg_op = 'UPDATE' and new.wbb_transfers is distinct from old.wbb_transfers)
  ) then
    raise exception 'Use the Transfer action to change transfer records.';
  end if;
  if exists (
    select 1 from jsonb_each(new.wbb_transfers) as record(id, entry)
    where not exists (
      select 1 from jsonb_array_elements(new.assets) as asset
      where asset->>'historyId' = entry->>'account'
        and asset->>'currency' = entry->>'currency' and asset->>'type' = 'Asset'
    )
  ) then
    raise exception 'Reverse active transfers before removing an account or changing its currency.';
  end if;
  return new;
end;
$$;

create trigger guard_wealth_transfers
before insert or update of assets, wbb_transfers or delete on public.wealth_profiles
for each row execute function wbb_private.guard_wealth_transfers();

create function public.wbb_wealth_transfer(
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

revoke all on function public.wbb_wealth_transfer(uuid, uuid, integer, uuid[], jsonb, jsonb)
  from public, anon, authenticated;
grant execute on function public.wbb_wealth_transfer(uuid, uuid, integer, uuid[], jsonb, jsonb)
  to authenticated;
