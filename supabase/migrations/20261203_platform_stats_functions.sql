-- Aggregate-only stats for the dashboard (signed-in users) and the public landing page (rounded).
-- Already applied to the production project on 2026-12-02; kept here for the record.
create or replace function public.get_platform_stats()
returns jsonb language sql stable security definer set search_path = public as $$
  select jsonb_build_object(
    'bids',                 (select count(*) from rfp_bids),
    'bids_with_docs',       (select count(*) from rfp_bids where doc_available),
    'documents_read',       (select count(distinct source_url) from pdf_contacts where data_source in ('box_pdf','pdf_direct') and source_url is not null and source_url <> ''),
    'contacts',             (select count(*) from pdf_contacts),
    'contacts_with_email',  (select count(*) from pdf_contacts where email is not null and email <> ''),
    'emails_drafted',       (select count(*) from pdf_contacts where sales_email_draft is not null and sales_email_draft <> ''),
    'organizations',        (select count(distinct lower(trim(institution))) from rfp_bids where institution is not null and trim(institution) <> ''),
    'repeat_organizations', (select count(*) from (select 1 from rfp_bids where institution is not null and trim(institution) <> '' group by lower(trim(institution)) having count(*) > 1) t),
    'states',               (select count(distinct state) from rfp_bids where state is not null and state <> '' and state <> 'FED'),
    'sources',              (select count(*) from sources)
  );
$$;

create or replace function public.get_public_stats()
returns jsonb language sql stable security definer set search_path = public as $$
  select jsonb_build_object(
    'bids',          (select (count(*) / 100) * 100 from rfp_bids),
    'documents',     (select (count(distinct source_url) / 100) * 100 from pdf_contacts where data_source in ('box_pdf','pdf_direct') and source_url is not null and source_url <> ''),
    'organizations', (select (count(distinct lower(trim(institution))) / 100) * 100 from rfp_bids where institution is not null and trim(institution) <> ''),
    'states',        (select count(distinct state) from rfp_bids where state is not null and state <> '' and state <> 'FED')
  );
$$;

revoke all on function public.get_platform_stats() from public, anon;
grant execute on function public.get_platform_stats() to authenticated;
revoke all on function public.get_public_stats() from public;
grant execute on function public.get_public_stats() to anon, authenticated;
