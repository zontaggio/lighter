<?php
require '/var/www/html/vendor/autoload.php';
$app = require '/var/www/html/bootstrap/app.php';
$app->make(Illuminate\Contracts\Console\Kernel::class)->bootstrap();
$out = ['tables' => [], 'models' => []];
foreach (DB::select("select table_name, column_name, data_type, is_nullable, column_default from information_schema.columns where table_schema='public' order by table_name, ordinal_position") as $c) {
    $out['tables'][$c->table_name]['columns'][] = [$c->column_name, $c->data_type, $c->is_nullable === 'YES', $c->column_default];
}
foreach (DB::select("select tablename, indexname, indexdef from pg_indexes where schemaname='public' order by tablename, indexname") as $i) $out['tables'][$i->tablename]['indexes'][] = $i->indexdef;
foreach (DB::select("select conrelid::regclass::text t, pg_get_constraintdef(oid) d from pg_constraint where contype='f'") as $f) $out['tables'][trim($f->t,'"')]['fks'][] = $f->d;
foreach (glob('/var/www/html/app/Models/*.php') as $f) {
    $cls = 'App\\Models\\'.basename($f, '.php');
    try { $r = new ReflectionClass($cls); if ($r->isAbstract() || ! $r->isSubclassOf(Illuminate\Database\Eloquent\Model::class)) continue; $m = $r->newInstance(); } catch (Throwable $e) { fwrite(STDERR, $cls.': '.$e->getMessage()."\n"); continue; }
    $g = fn ($p) => (function () use ($p) { return $this->{$p}; })->call($m);
    $out['models'][basename($f, '.php')] = ['table' => $m->getTable(), 'casts' => array_map(fn ($c) => is_string($c) ? $c : gettype($c), $m->getCasts()), 'hidden' => $m->getHidden(), 'appends' => $g('appends'), 'attributes' => $m->getAttributes(), 'soft' => method_exists($m, 'trashed'), 'with' => $g('with'), 'withCount' => $g('withCount')];
}
echo json_encode($out, JSON_UNESCAPED_SLASHES);
