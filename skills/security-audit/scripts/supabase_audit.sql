-- Read-only Supabase security check: reads catalogs only, no row data, no writes.
-- Run next to the built-in security advisors. Every row is a lead to confirm, not a verdict.
-- If the project exposes schemas other than public, add them to the list below.
with exposed as (
  select oid, nspname from pg_namespace where nspname in ('public')
),
rel as (
  select c.oid, e.nspname || '.' || c.relname as name, c.relkind, c.relrowsecurity, c.reloptions,
         -- also catches column-level grants
         has_any_column_privilege('anon', c.oid, 'select,insert,update')
           or has_table_privilege('anon', c.oid, 'delete') as anon,
         has_any_column_privilege('authenticated', c.oid, 'select,insert,update')
           or has_table_privilege('authenticated', c.oid, 'delete') as authed
  from pg_class c join exposed e on e.oid = c.relnamespace
  where c.relkind in ('r', 'p', 'v', 'm', 'f')
),
fn as (
  select p.oid::regprocedure::text as name, p.proconfig,
         has_function_privilege('anon', p.oid, 'execute') as anon,
         has_function_privilege('authenticated', p.oid, 'execute') as authed
  from pg_proc p join exposed e on e.oid = p.pronamespace
  where p.prosecdef and p.prorettype <> 'trigger'::regtype
),
pol as (
  select schemaname || '.' || tablename || ' / ' || policyname as name, cmd, roles::text as roles,
         coalesce(qual, '') as q, coalesce(with_check, '') as w
  from pg_policies
  where permissive = 'PERMISSIVE'
    and (schemaname in (select nspname from exposed) or (schemaname = 'storage' and tablename = 'objects'))
    and roles && array['public', 'anon', 'authenticated']::name[]
),
findings(rank, level, issue, object, note) as (
  select 1, 'CRITICAL', 'Table without RLS, open to the API', name,
         case when anon then 'Anyone with the public key' else 'Any logged-in user' end
  from rel where relkind in ('r', 'p') and not relrowsecurity and (anon or authed)
  union all
  select 4, 'LOW', 'Table without RLS (no API grants now)', name, 'Enable RLS so a later grant does not open it'
  from rel where relkind in ('r', 'p') and not relrowsecurity and not (anon or authed)
  union all
  select 2, 'HIGH', 'View ignores RLS of its tables', name, 'Set security_invoker = true, or confirm it is meant to be public'
  from rel where relkind = 'v' and (anon or authed)
    and not coalesce(reloptions, '{}') && array['security_invoker=true', 'security_invoker=on', 'security_invoker=1']
  union all
  -- 28 = insert (8) + update (4) + delete (16): Postgres passes writes on simple views to the table
  select 1, 'CRITICAL', 'Writable view that ignores RLS', r.name,
         case when p.role = 'anon' then 'Anyone with the public key' else 'Any logged-in user' end
           || ' can change the table behind it. Revoke all, then grant select only'
  from rel r cross join (values ('anon'), ('authenticated')) p(role)
  where r.relkind = 'v'
    and not coalesce(r.reloptions, '{}') && array['security_invoker=true', 'security_invoker=on', 'security_invoker=1']
    and pg_relation_is_updatable(r.oid, false) & 28 <> 0
    and (has_any_column_privilege(p.role, r.oid, 'insert,update') or has_table_privilege(p.role, r.oid, 'delete'))
  union all
  select 2, 'HIGH', 'Materialized view or foreign table open to the API', name, 'RLS does not apply here'
  from rel where relkind in ('m', 'f') and (anon or authed)
  union all
  select 2, 'HIGH', 'SECURITY DEFINER function callable from the API', name,
         case when anon then 'Anyone with the public key; ' else 'Any logged-in user; ' end || 'read its body for a permission check'
  from fn where anon or authed
  union all
  select 3, 'MEDIUM', 'SECURITY DEFINER function without fixed search_path', name, 'Add: set search_path = '''''
  from fn where not exists (select 1 from unnest(coalesce(proconfig, '{}')) s where s like 'search_path=%')
  union all
  select 2, 'HIGH', 'Policy lets everyone write', name, cmd || ' to ' || roles
  from pol where cmd <> 'SELECT' and (q = 'true' or w = 'true')
  union all
  select 3, 'REVIEW', 'Policy lets everyone read', name, 'to ' || roles || '; fine only for public content'
  from pol where cmd = 'SELECT' and q = 'true'
  union all
  select 2, 'HIGH', 'Policy trusts user_metadata', name, 'Users can edit their own user_metadata'
  from pol where q || w ~ 'user_metadata'
  union all
  select 3, 'REVIEW', 'Policy checks login but maybe not ownership', name, cmd || ': ' || left(q || ' ' || w, 120)
  from pol where q || w ~* 'uid\(\)[^=]*is not null|role\(\)[^=]*= ''authenticated'''
  union all
  select 3, 'REVIEW', 'Public storage bucket', id, 'Every file is readable by URL'
  from storage.buckets where public
  union all
  select 5, 'INFO', 'RLS on, no policies', name, 'Blocks all API access; fine if intended'
  from rel where relkind in ('r', 'p') and relrowsecurity
    and not exists (select 1 from pg_policy p where p.polrelid = rel.oid)
)
select level, issue, object, note from findings order by rank, issue, object;
