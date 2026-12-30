<?php
// Run through bench/templates.sh so both parsers receive the same revision of the catalog.
// Every write rolls back. Do not let file mounts start background work.
use App\Models\{Server, Project, Service, StandaloneDocker};
use Illuminate\Support\Facades\{DB, Bus, Queue};

require 'vendor/autoload.php';
$app = require 'bootstrap/app.php';
$app->make(Illuminate\Contracts\Console\Kernel::class)->bootstrap();
Bus::fake();
Queue::fake();
DB::beginTransaction();
try {
    $server = Server::findOrFail(0);
    $server->forceFill(['ip'=>'10.0.0.1','name'=>'reference-server'])->save();
    $server->settings->update(['generate_exact_labels'=>false]);
    $dest = StandaloneDocker::whereServerId(0)->firstOrFail();
    $project = Project::forceCreate(['name'=>'test','team_id'=>0]);
    $env = $project->environments()->firstOrFail();
    foreach (json_decode(stream_get_contents(STDIN), true, flags: JSON_THROW_ON_ERROR) as $name => $template) {
        DB::beginTransaction();
        try {
            $service = Service::forceCreate(['name'=>$name,'service_type'=>$name,'environment_id'=>$env->id,
                'server_id'=>0,'destination_id'=>$dest->id,'destination_type'=>$dest->getMorphClass(),
                'docker_compose_raw'=>$template['compose']]);
            $service->forceFill(['uuid'=>'referenceservice00000001'])->save();
            $parsed = $service->fresh()->parse();
            $json = json_encode($parsed, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
            foreach ($service->applications->concat($service->databases) as $part) {
                $json = str_replace($part->uuid, 'part-'.$part->name, $json);
            }
            echo json_encode($name),"\t",$json,"\n";
        } catch (Throwable $e) {
            file_put_contents('php://stderr', $name.': '.$e->getMessage()."\n");
        } finally {
            DB::rollBack();
        }
    }
} finally {
    DB::rollBack();
}
