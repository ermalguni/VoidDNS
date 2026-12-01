import { useEffect, useRef, useState } from 'react';
import { Alert, Badge, Button, Group, NumberInput, Paper, Select, Skeleton, Stack, Table, Tabs, Text, TextInput, Title } from '@mantine/core';
import { useForm } from '@mantine/form';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Link, useLocation, useNavigate, useParams, useSearchParams } from 'react-router-dom';
import { ApiError, useApi, useWrite, type Schema } from '../api';
import { ErrorNotice, PageHeading } from '../components';
import { DomainLink, requestsForDomain } from '../DomainInspection';
import { ResourceEditor, SourceImportStatus } from './Collections';

export function BlocklistDetailsPage() {
  const { id = '' } = useParams();
  const api = useApi();
  const client = useQueryClient();
  const navigate = useNavigate();
  const { key: viewKey } = useLocation();
  const [params, setParams] = useSearchParams();
  const [selection, setSelection] = useState<{ action: 'edit' | 'refresh' | 'delete'; id: string } | null>(null);
  const sourcePath = `/blocklists/${encodeURIComponent(id)}`;
  const source = useQuery({ queryKey: ['/blocklists', sourcePath], queryFn: ({ signal }) => api.read<Schema<'SourceView'>>(sourcePath, signal), refetchInterval: 5000 });
  const view = source.data?.data;
  const tab = params.get('tab') === 'settings' ? 'settings' : 'domains';
  const requestedSnapshot = params.get('snapshot');
  const snapshot = requestedSnapshot === 'saved' || requestedSnapshot === 'active' ? requestedSnapshot : view?.enabled === false ? 'saved' : 'active';
  const mode = params.has('domain') ? 'domain' : 'prefix';
  const filter = params.get(mode) ?? '';
  const limitValue = Number(params.get('limit') ?? 50);
  const limit = Number.isInteger(limitValue) && limitValue >= 1 && limitValue <= 100 ? limitValue : 50;
  const after = params.get('after');
  const form = useForm({ initialValues: { mode, filter, limit: limit as number | string }, validate: { limit: value => typeof value === 'number' && Number.isInteger(value) && value >= 1 && value <= 100 ? null : 'Choose an integer from 1 to 100.' } });
  useEffect(() => { form.setValues({ mode, filter, limit }); }, [mode, filter, limit]);
  const query = new URLSearchParams({ snapshot, limit: String(limit) });
  if (filter) query.set(mode, filter);
  if (after) query.set('after', after);
  const path = `${sourcePath}/domains?${query}`;
  const domains = useQuery({ queryKey: ['/blocklists', path], queryFn: ({ signal }) => api.read<Schema<'ListDomainPage'>>(path, signal), enabled: Boolean(view) && tab === 'domains' });
  const unavailable = domains.error instanceof ApiError && domains.error.code === 'SnapshotUnavailable';
  const stale = domains.error instanceof ApiError && domains.error.code === 'StaleCursor';
  function change(values: Record<string, string | null>, resetPage = true) {
    const next = new URLSearchParams(params);
    for (const [key, value] of Object.entries(values)) { if (value) next.set(key, value); else next.delete(key); }
    if (resetPage) { next.delete('after'); next.delete('previous'); }
    setParams(next);
  }
  const page = domains.data?.data;
  return <Stack gap="lg">
    <Link to="/blocklists">← Blocklist sources</Link>
    <PageHeading title={view?.name || id} description={view?.name ? id : undefined} />
    <ErrorNotice error={source.error} />
    {source.isPending ? <Skeleton height={100} /> : source.isError ? <Button variant="default" onClick={() => void source.refetch()}>Retry loading source</Button> : view ? <>
      <SourceImportStatus source={view} />
      {view.status.last_error ? <Alert color={view.status.state === 'unavailable' ? 'orange' : 'gray'} title="Latest import failed">{view.status.state === 'degraded' ? 'Compatible last-known-good data is retained indefinitely. Enabled sources continue using it for DNS.' : 'No compatible snapshot is available.'} {!view.enabled ? 'This source is disabled and does not contribute DNS rules.' : ''}</Alert> : null}
      <Tabs value={tab} onChange={value => change({ tab: value === 'settings' ? 'settings' : null }, false)}>
        <Tabs.List><Tabs.Tab value="domains">Domains</Tabs.Tab><Tabs.Tab value="settings">Settings</Tabs.Tab></Tabs.List>
        <Tabs.Panel value="domains" pt="lg"><Stack gap="md">
          <Group align="end" justify="space-between"><Select label="Snapshot" value={snapshot} allowDeselect={false} data={[{ value: 'active', label: 'Active · used by DNS now' }, { value: 'saved', label: 'Saved · durable imported data' }]} onChange={value => { if (value) change({ snapshot: value }); }} /><Button variant="default" loading={domains.isFetching || source.isFetching} onClick={() => { void source.refetch(); void domains.refetch(); }}>Reload</Button></Group>
          <Text size="sm" c="dimmed">{snapshot === 'active' ? 'Imported names in the current RAM snapshot. Explicit rules and local records can override list membership.' : 'Imported names stored on disk. Saved data is not necessarily active. A disabled source never contributes blocking policy.'}</Text>
          <form onSubmit={form.onSubmit(values => change({ domain: values.mode === 'domain' ? values.filter.trim() : null, prefix: values.mode === 'prefix' ? values.filter.trim() : null, limit: String(values.limit) }))}><Group align="start">
            <Select label="Search mode" allowDeselect={false} data={[{ value: 'prefix', label: 'Name prefix' }, { value: 'domain', label: 'Exact name' }]} {...form.getInputProps('mode')} />
            <TextInput label={form.values.mode === 'domain' ? 'Exact domain' : 'Domain prefix'} placeholder="All imported names" style={{ flex: '1 1 180px' }} {...form.getInputProps('filter')} />
            <NumberInput label="Rows per page" min={1} max={100} allowDecimal={false} w={140} {...form.getInputProps('limit')} /><Button type="submit" variant="light" mt={25}>Search</Button>{filter ? <Button variant="subtle" mt={25} onClick={() => change({ domain: null, prefix: null })}>Clear search</Button> : null}
          </Group></form>
          {domains.isPending ? <Skeleton height={180} /> : unavailable ? <Alert color="gray" title="Snapshot unavailable">There is no {snapshot} snapshot available for this source. {snapshot === 'active' ? 'Try the saved snapshot or check source settings.' : 'A successful import is required before saved domains can be browsed.'}</Alert> : stale ? <Alert color="orange" title="Snapshot changed"><Stack gap="sm"><Text size="sm">The cursor belongs to an older snapshot. Restart from the first page; the domain filter will be kept.</Text><Button variant="default" onClick={() => { change({ after: null }); void client.invalidateQueries({ queryKey: ['/blocklists'] }); }}>Restart listing</Button></Stack></Alert> : domains.isError ? <><ErrorNotice error={domains.error} /><Button variant="default" onClick={() => void domains.refetch()}>Retry loading domains</Button></> : page ? <>
            <Group gap="sm"><Badge color={page.snapshot.active ? 'teal' : 'gray'} variant="light">{page.snapshot.kind === 'saved' ? 'Saved snapshot' : 'Active snapshot'} · {page.snapshot.active ? 'Currently used by DNS' : 'Not currently used by DNS'}</Badge><Text size="sm">{page.snapshot.domain_count.toLocaleString()} imported domains</Text></Group>
            <Text size="xs" c="dimmed">Snapshot {page.snapshot.version} · Last successful import: {page.snapshot.last_success_at_ms === null ? 'Unknown' : new Date(page.snapshot.last_success_at_ms).toLocaleString()}</Text>
            <Text size="sm">Match kind: {page.snapshot.match_kind === 'suffix' ? 'Suffix · each imported domain matches its apex and all label-boundary descendants.' : 'Exact · each imported domain matches only that name, not its subdomains.'}</Text>
            {page.items.length ? <Table verticalSpacing="sm" withTableBorder><Table.Thead><Table.Tr><Table.Th>Imported domain</Table.Th><Table.Th>Actions</Table.Th></Table.Tr></Table.Thead><Table.Tbody>{page.items.map(domain => <Table.Tr key={domain}><Table.Td><DomainLink domain={domain} /></Table.Td><Table.Td><Group gap="sm"><Link to={requestsForDomain(domain, params)}>View requests</Link><Link to={`/domains?${new URLSearchParams({ domain, create: 'allow' })}`}>Add allow rule</Link></Group></Table.Td></Table.Tr>)}</Table.Tbody></Table> : <Text c="dimmed" py="lg">{filter ? 'No imported names match this search.' : 'This snapshot contains no imported names.'}</Text>}
            <Group justify="space-between"><Text size="sm" c="dimmed">{after ? 'Continued page' : 'First page'} · {page.items.length} names</Text><Group gap="xs"><Button variant="default" disabled={!after || domains.isFetching} onClick={() => { const next = new URLSearchParams(params); const previous = next.getAll('previous'); const cursor = previous.pop(); next.delete('previous'); previous.forEach(value => next.append('previous', value)); if (cursor) next.set('after', cursor); else next.delete('after'); setParams(next); }}>Back</Button><Button variant="default" disabled={!page.next_cursor || domains.isFetching} onClick={() => { if (page.next_cursor) { const next = new URLSearchParams(params); next.append('previous', after ?? ''); next.set('after', page.next_cursor); setParams(next); } }}>Next</Button></Group></Group>
          </> : null}
          <Text size="xs" c="dimmed">Imported domains are read-only. Change the upstream source or add an explicit allow rule; individual imported names cannot be deleted here.</Text>
        </Stack></Tabs.Panel>
        <Tabs.Panel value="settings" pt="lg"><Stack>
          <Table><Table.Tbody>{[['Source ID', view.id], ['Enabled', view.enabled ? 'Yes' : 'No'], ['Location', view.source.value], ['Kind', view.source.kind], ['Format', view.format], ['Provenance', view.api_managed ? 'API-managed' : 'Operator-provided']].map(([label, value]) => <Table.Tr key={label}><Table.Th>{label}</Table.Th><Table.Td>{value}</Table.Td></Table.Tr>)}</Table.Tbody></Table>
          <Group><Button onClick={() => setSelection({ action: 'edit', id })}>Edit source</Button><Button variant="light" onClick={() => setSelection({ action: 'refresh', id })}>Refresh source</Button><Button variant="subtle" color="red" onClick={() => setSelection({ action: 'delete', id })}>Delete source</Button></Group>
          {tab === 'settings' && source.data ? <TogglePreview
            key={JSON.stringify([id, viewKey, view.enabled])}
            path={sourcePath}
            source={source.data}
            reloadSource={async () => {
              const next = await source.refetch({ throwOnError: true });
              return next.data;
            }}
          /> : null}
          <Text size="sm" c="dimmed">All sources use the global refresh settings on the Blocklists page. Disabling removes active memberships, but scheduled and manual imports still update saved snapshots. Manual refresh remains available when global scheduling is off. Refresh uses active definitions, not unapplied configuration changes. DNS lookups use RAM only.</Text>
        </Stack></Tabs.Panel>
      </Tabs>
    </> : null}
    {selection ? <ResourceEditor kind="blocklists" selection={selection} onClose={() => setSelection(null)} onComplete={() => { if (selection.action === 'delete') navigate('/blocklists'); else { setSelection(null); change({ after: null }); } }} /> : null}
  </Stack>;
}

type PreviewWindow = '24h' | '7d';
type Preview = Schema<'BlocklistPreview'>;
type SourceRevision = { data: Schema<'SourceView'>; etag: string };
type PreviewResult = { data: Preview; etag: string; body: Schema<'Source'> };
type PreviewState =
  | { kind: 'idle' | 'loading' | 'applying' | 'stale' }
  | { kind: 'ready'; result: PreviewResult }
  | { kind: 'error'; error: unknown };

function TogglePreview({ path, source, reloadSource }: {
  path: string;
  source: SourceRevision;
  reloadSource(): Promise<SourceRevision | undefined>;
}) {
  const api = useApi();
  const writer = useWrite();
  const [window, setWindow] = useState<PreviewWindow>('24h');
  const [state, setState] = useState<PreviewState>({ kind: 'idle' });
  const pending = useRef<AbortController | null>(null);
  useEffect(() => () => pending.current?.abort(), []);

  const enabled = !source.data.enabled;
  const action = enabled ? 'enable' : 'disable';
  const result = state.kind === 'ready' ? state.result : null;
  const stale = state.kind === 'stale' || (result !== null && result.etag !== source.etag);
  const writing = writer.busy || writer.operation?.status === 'running' || writer.operation?.status === 'queued';
  const applying = state.kind === 'applying';

  async function runPreview() {
    pending.current?.abort();
    const request = new AbortController();
    pending.current = request;
    setState({ kind: 'loading' });
    try {
      const query = new URLSearchParams({ enabled: String(enabled), window });
      const reply = await api.read<Preview>(`${path}/preview?${query}`, request.signal);
      if (request.signal.aborted) return;
      const baseline = reply.etag === source.etag ? source : await reloadSource();
      if (request.signal.aborted) return;
      const view = baseline?.data;
      if (!reply.etag || reply.etag !== baseline?.etag || !view || view.id !== reply.data.source_id || view.enabled === enabled || reply.data.enabled !== enabled) {
        setState({ kind: 'stale' });
        return;
      }
      const body: Schema<'Source'> = { id: view.id, name: view.name, enabled, source: view.source, format: view.format, api_managed: view.api_managed };
      setState({ kind: 'ready', result: { data: reply.data, etag: reply.etag, body } });
    } catch (error) {
      if (request.signal.aborted) return;
      setState(error instanceof ApiError && error.code === 'PreviewStale' ? { kind: 'stale' } : { kind: 'error', error });
      if (error instanceof ApiError && error.code === 'NoChange') {
        void reloadSource().catch(() => { /* The source query displays the error. */ });
      }
    }
  }

  async function apply() {
    if (!result || stale || writing || applying) return;
    const request = pending.current;
    if (!request || request.signal.aborted) return;
    setState({ kind: 'applying' });
    try {
      await writer.submit(path, 'PUT', result.body, result.etag);
      if (!request.signal.aborted) setState({ kind: 'idle' });
    } catch (error) {
      if (request.signal.aborted) return;
      if (error instanceof ApiError && error.status === 412) {
        setState({ kind: 'stale' });
        void reloadSource().catch(() => { /* The source query displays the error. */ });
      } else {
        setState({ kind: 'error', error });
      }
    }
  }

  return <Paper withBorder p="md">
    <Stack gap="sm">
      <Title order={3}>Preview {action === 'enable' ? 'enabling' : 'disabling'} this source</Title>
      <Text size="sm" c="dimmed">Replay recorded requests against current DNS policy with and without this source. A preview does not change settings or fetch source contents.</Text>
      {enabled ? <Alert color="gray" title="Saved snapshot only">Enabling normally attempts a fresh import. If the contents have changed since the saved import, the actual impact can differ from this preview.</Alert> : null}
      <Group align="end">
        <Select label="Request history window" value={window} allowDeselect={false} disabled={applying} data={[{ value: '24h', label: 'Last 24 hours' }, { value: '7d', label: 'Last 7 days' }]} onChange={value => {
          if (value !== '24h' && value !== '7d') return;
          pending.current?.abort();
          setWindow(value);
          setState({ kind: 'idle' });
        }} />
        <Button variant="light" onClick={() => void runPreview()} loading={state.kind === 'loading'} disabled={applying}>{stale || result ? 'Refresh preview' : state.kind === 'error' ? 'Retry preview' : 'Run preview'}</Button>
      </Group>
      {stale ? <Alert color="orange" title="Preview out of date" role="alert">Policy or source state changed. Refresh the preview before applying.</Alert> : null}
      {state.kind === 'error' ? <PreviewError error={state.error} enabled={enabled} /> : null}
      {result && !stale ? <PreviewSummary preview={result.data} /> : null}
      {applying || (result && !stale) ? <Group><Button color={enabled ? undefined : 'orange'} loading={applying} disabled={writing || applying} onClick={() => void apply()}>{enabled ? 'Enable source' : 'Disable source'}</Button></Group> : null}
    </Stack>
  </Paper>;
}

function PreviewError({ error, enabled }: { error: unknown; enabled: boolean }) {
  if (error instanceof ApiError && error.code === 'SnapshotUnavailable') {
    return <Alert color="orange" title="Snapshot unavailable" role="alert">{enabled ? 'A compatible saved import is required. Refresh the source, then retry the preview.' : 'There is no active snapshot to preview. Inspect the source health, then retry.'}</Alert>;
  }
  if (error instanceof ApiError && error.code === 'NoChange') {
    return <Alert color="orange" title="Source already changed" role="alert">The source is already {enabled ? 'enabled' : 'disabled'}. Check its current settings before previewing another change.</Alert>;
  }
  return <ErrorNotice error={error} />;
}

function PreviewSummary({ preview }: { preview: Preview }) {
  const counts = [
    ['Evaluated queries', preview.evaluated_queries],
    ['Newly blocked', preview.newly_blocked_queries],
    ['Newly unblocked', preview.newly_unblocked_queries],
    ['Affected clients', preview.affected_clients],
    ['Affected domains', preview.affected_domains],
  ] as const;
  const formatTime = (ms: number) => new Date(ms).toLocaleString();
  return <Stack gap="sm" aria-live="polite">
    <Group gap="sm">
      <Badge variant="light">{preview.snapshot.kind === 'saved' ? 'Saved snapshot' : 'Active snapshot'}</Badge>
      <Text size="xs" c="dimmed">Version {preview.snapshot.version}</Text>
    </Group>
    <Text size="sm" c="dimmed">{formatTime(preview.from_ms)} to {formatTime(preview.to_ms)}</Text>
    {preview.history_limited ? <Alert color="orange" title="Limited request history">Counts cover only the {preview.evaluated_queries.toLocaleString()} most recent eligible queries in this window.</Alert> : null}
    <Group gap="md">{counts.map(([label, count]) => <Stack key={label} gap={0}><Text size="lg" fw={600}>{count.toLocaleString()}</Text><Text size="xs" c="dimmed">{label}</Text></Stack>)}</Group>
    {preview.evaluated_queries === 0 ? <Text size="sm">No recorded queries were available to evaluate. The impact on future queries is unknown.</Text> : preview.affected_domains === 0 ? <Text size="sm">No evaluated queries would change blocking status.</Text> : <>
      <Title order={4}>Most affected queried domains</Title>
      {preview.affected_domains > preview.domains.length ? <Text size="sm" c="dimmed">Showing the top {preview.domains.length} of {preview.affected_domains.toLocaleString()} affected domains.</Text> : null}
      <Table.ScrollContainer minWidth={500}>
        <Table withTableBorder>
          <Table.Thead><Table.Tr><Table.Th>Queried domain</Table.Th><Table.Th>Newly blocked</Table.Th><Table.Th>Newly unblocked</Table.Th><Table.Th>Affected clients</Table.Th></Table.Tr></Table.Thead>
          <Table.Tbody>{preview.domains.map(row => <Table.Tr key={row.domain}><Table.Td>{row.domain}</Table.Td><Table.Td>{row.newly_blocked_queries.toLocaleString()}</Table.Td><Table.Td>{row.newly_unblocked_queries.toLocaleString()}</Table.Td><Table.Td>{row.affected_clients.toLocaleString()}</Table.Td></Table.Tr>)}</Table.Tbody>
        </Table>
      </Table.ScrollContainer>
    </>}
  </Stack>;
}
