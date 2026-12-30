<?php
// Run with php artisan tinker --execute in the disposable official image.
// Only renders notifications. Never calls a channel, dispatcher or mailer.
Illuminate\Support\Facades\URL::forceRootUrl("https://example.com");
Illuminate\Support\Facades\URL::forceScheme("https");
$server=App\Models\Server::findOrFail(0);
$server->uuid='server-id';
$server->name='example';
$server->ip='192.0.2.1';
$token=(new App\Models\PersonalAccessToken)->forceFill(['name'=>'demo','expires_at'=>'2030-05-01 12:00:00']);
$project=(new App\Models\Project)->forceFill(['uuid'=>'project-id','name'=>'example']);
$env=(new App\Models\Environment)->forceFill(['uuid'=>'env-id','name'=>'production'])->setRelation('project',$project);
$app=(new App\Models\Application)->forceFill(['uuid'=>'app-id','name'=>'demo','fqdn'=>'https://demo.example.com','build_pack'=>'nixpacks'])->setRelation('environment',$env);
$task=(new App\Models\ScheduledTask)->forceFill(['uuid'=>'task-id','name'=>'run','consecutive_failures'=>1])->setRelation('application',$app);
$db=(new App\Models\StandalonePostgresql)->forceFill(['uuid'=>'db-id','name'=>'store'])->setRelation('environment',$env);
$backup=(new App\Models\ScheduledDatabaseBackup)->forceFill(['uuid'=>'backup-id','frequency'=>'daily','missing_backup_notification_days'=>3])->setRelation('database',$db);
$volume=(new App\Models\LocalPersistentVolume)->forceFill(['name'=>'data'])->setRelation('resource',$app);
$storage=(new App\Models\ScheduledVolumeBackup)->forceFill(['uuid'=>'volume-id','frequency'=>'daily','missing_backup_notification_days'=>3])->setRelation('backupable',$volume);
$execution=(new App\Models\ScheduledVolumeBackupExecution)->forceFill(['uuid'=>'exec-id','recovery_error'=>'unknown'])->setRelation('scheduledVolumeBackup',$storage);
$app->restart_count=3;
$app->max_restart_count=3;
$server->outdatedInfo=['type'=>'patch_update','current'=>'3.1.1','latest'=>'3.1.2','upgrade_target'=>'3.1.2'];
foreach (['Test','Reachable','Unreachable','ForceEnabled','ForceDisabled','HostKeyChanged','DockerCleanupSuccess','DockerCleanupFailed','HighDiskUsage','TaskSuccess','TaskFailed','ApiTokenExpiringNotification','ApiTokenFailingNotification','DeploymentSuccess','DeploymentFailed','ContainerRestarted','HetznerDeletionFailed','BackupSuccess','BackupFailed','BackupSuccessWithS3Warning','BackupMissing','VolumeBackupSuccess','VolumeBackupFailed','VolumeBackupMissing','RecoveryFailed','ScheduledJobRecovered','GeneralNotification','StatusChanged','RestartLimitReached','ServerPatchCheck','TraefikVersionOutdated','SslExpirationNotification','VulnerabilityDigest','ExploitedProblemFound'] as $name) {
    $class='App\\Notifications\\Server\\'.$name;
    $n=match ($name) {
        'Test'=>new App\Notifications\Test(),
        'HighDiskUsage'=>new $class($server,93,90),
        'DockerCleanupSuccess','DockerCleanupFailed'=>new $class($server,'Result'),
        'TaskSuccess'=>new App\Notifications\ScheduledTask\TaskSuccess($task,'Result'),
        'TaskFailed'=>new App\Notifications\ScheduledTask\TaskFailed($task,'Result'),
        'ApiTokenExpiringNotification'=>new App\Notifications\ApiTokenExpiringNotification($token),
        'ApiTokenFailingNotification'=>new App\Notifications\ApiTokenFailingNotification($token,12,'GET /resources'),
        'DeploymentSuccess'=>new App\Notifications\Application\DeploymentSuccess($app,'deploy-id'),
        'DeploymentFailed'=>new App\Notifications\Application\DeploymentFailed($app,'deploy-id'),
        'ContainerRestarted'=>new App\Notifications\Container\ContainerRestarted('web',$server),
        'HetznerDeletionFailed'=>new $class(42,0,'Result'),
        'BackupSuccess'=>new App\Notifications\Database\BackupSuccess($backup,$db,'users'),
        'BackupFailed'=>new App\Notifications\Database\BackupFailed($backup,$db,'Result','users'),
        'BackupSuccessWithS3Warning'=>new App\Notifications\Database\BackupSuccessWithS3Warning($backup,$db,'users','Result'),
        'BackupMissing'=>new App\Notifications\Database\BackupMissing($backup,null),
        'VolumeBackupSuccess'=>new App\Notifications\VolumeBackup\BackupSuccess($storage),
        'VolumeBackupFailed'=>new App\Notifications\VolumeBackup\BackupFailed($storage,'Result'),
        'VolumeBackupMissing'=>new App\Notifications\VolumeBackup\BackupMissing($storage,null),
        'RecoveryFailed'=>new App\Notifications\VolumeBackup\RecoveryFailed($execution),
        'ScheduledJobRecovered'=>new App\Notifications\ScheduledJobRecovered('scheduled_task_failure','Scheduled task (run)','task_recovered'),
        'GeneralNotification'=>new App\Notifications\Internal\GeneralNotification('Result'),
        'StatusChanged'=>new App\Notifications\Application\StatusChanged($app),
        'RestartLimitReached'=>new App\Notifications\Application\RestartLimitReached($app),
        'ServerPatchCheck'=>new $class($server,['total_updates'=>2,'security_updates'=>1,'osId'=>'ubuntu','package_manager'=>'apt']),
        'TraefikVersionOutdated'=>new $class(collect([$server])),
        'SslExpirationNotification'=>new App\Notifications\SslExpirationNotification([$db]),
        'VulnerabilityDigest'=>new App\Notifications\ImageScan\VulnerabilityDigest(['resources'=>[['name'=>'demo','uuid'=>'app-id','url'=>'https://example.com/project/project-id/environment/env-id/application/app-id/vulnerabilities','status'=>'check_needed','badge'=>'Check needed','why'=>[],'action'=>null]],'servers'=>[],'ignores'=>[]]),
        'ExploitedProblemFound'=>new App\Notifications\ImageScan\ExploitedProblemFound($app,[['finding'=>App\Services\ImageScan\Finding::fromArray(['id'=>'CVE-2025-0001','displayId'=>'CVE-2025-0001','package'=>'test','version'=>'1','kev'=>true,'severity'=>'high','fixState'=>'not-fixed']),'action'=>null]]),
        default=>new $class($server),
    };
    $out=['name'=>Illuminate\Support\Str::snake($name)];
    foreach(['Discord','Slack','Pushover','Telegram','Webhook','Mail'] as $channel) {
        $method='to'.$channel;
        if (!method_exists($n,$method))continue;
        $v=$n->$method();
        if (!$v)continue;
        if ($channel==='Discord'){
            $fields=$v->toPayload()['embeds'][0]['fields'];
            array_pop($fields); // Timestamp is supplied by the delivery clock.
            $v=get_object_vars($v)+['fields'=>$fields];
        }
        if ($channel==='Mail')$v=['subject'=>$v->subject,'html'=>view($v->view,$v->viewData)->render()];
        $out[strtolower($channel)]=$v;
    }
    echo str_replace(base_url(),"https://example.com",json_encode($out,JSON_UNESCAPED_SLASHES|JSON_UNESCAPED_UNICODE|JSON_THROW_ON_ERROR))."\n";
}
