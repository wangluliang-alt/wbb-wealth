-- Keep the privileged implementation outside the API-exposed schema.
alter function public.wbb_wealth_transfer(uuid, uuid, integer, uuid[], jsonb, jsonb)
  set schema wbb_private;

revoke all on table wbb_private.wealth_transfer_operations from public, anon, authenticated;
revoke all on function wbb_private.guard_wealth_transfers() from public, anon, authenticated;
grant usage on schema wbb_private to authenticated;

create function public.wbb_wealth_transfer(
  request_id uuid, transfer_id uuid, expected_version integer,
  previous_profiles uuid[], replacement jsonb, expected_revisions jsonb
) returns void
language sql security invoker set search_path = ''
as $$
  select wbb_private.wbb_wealth_transfer($1, $2, $3, $4, $5, $6);
$$;

revoke all on function public.wbb_wealth_transfer(uuid, uuid, integer, uuid[], jsonb, jsonb)
  from public, anon, authenticated;
grant execute on function public.wbb_wealth_transfer(uuid, uuid, integer, uuid[], jsonb, jsonb)
  to authenticated;
