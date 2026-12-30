<?php
// Disposable baseline only. Supply rows the REST API cannot create without a
// running workload, a real provider account, or an external notification.
require "vendor/autoload.php";
$app = require "bootstrap/app.php";
$app->make(Illuminate\Contracts\Console\Kernel::class)->bootstrap();

DB::transaction(function () {
    // The baseline replaces host.docker.internal after the first SSH probe.
    DB::table('server_settings')->where('server_id',0)->update(['ssh_host_key'=>getenv('HOST_KEY'),'ssh_host_key_source'=>'manual','ssh_host_key_pending'=>null]);
    if (DB::table('cloud_init_scripts')->whereName('Import')->exists()) return;
    function add($table, $values) {
        $cols = Schema::getColumnListing($table);
        $defaults = ['uuid'=>new_public_id(),'created_at'=>now(),'updated_at'=>now(),'team_id'=>0];
        return DB::table($table)->insertGetId($values + array_intersect_key($defaults,array_flip($cols)));
    }
    $r = DB::table('applications')->whereName('git')->first();
    $e = DB::table('environments')->find($r->environment_id);
    $owner = ['resource_type'=>App\Models\Application::class,'resource_id'=>$r->id];
    $dest = ['destination_type'=>App\Models\StandaloneDocker::class,'destination_id'=>0];
    $secret = fn()=>Crypt::encryptString(Str::random(12));
    add('cloud_init_scripts',['name'=>'Import','script'=>Crypt::encryptString("#cloud-config\npackages: []")]);
    add('cloud_provider_tokens',['provider'=>'hetzner','name'=>'test','token'=>$secret()]);
    $integration=add('integration_tokens',['provider'=>'infisical','name'=>'test','token'=>$secret(),'capabilities'=>'["secrets"]']);
    add('secret_manager_links',['resourceable_type'=>App\Models\Application::class,'resourceable_id'=>$r->id,'integration_token_id'=>$integration,'settings'=>'{}']);
    $s=add('servers',['name'=>'test','ip'=>'192.0.2.3','private_key_id'=>0,'server_metadata'=>'{"transfer":{"status":"pending","export_id":"test"}}']);
    add('server_settings',['server_id'=>$s,'is_reachable'=>false,'is_usable'=>false]);
    $network=add('standalone_dockers',['name'=>'test','network'=>'test','server_id'=>$s]);
    add('additional_destinations',['application_id'=>$r->id,'server_id'=>$s,'standalone_docker_id'=>$network]);
    add('application_previews',['application_id'=>$r->id,'pull_request_id'=>7,'pull_request_html_url'=>'https://example.org/7','fqdn'=>'https://preview.example.org']);
    DB::table('applications')->whereId($r->id)->update(['health_check_enabled'=>true,'health_check_path'=>'/health']);
    $queue=add('application_deployment_queues',['deployment_uuid'=>new_public_id(),'application_id'=>$r->id,'application_name'=>$r->name,'commit'=>str_repeat('a',40),'status'=>'finished','logs'=>'[{"output":"built","type":"stdout","order":1,"hidden":false}]','server_id'=>0,'server_name'=>'localhost','destination_id'=>0,'finished_at'=>now()]);
    foreach(['team'=>[],'server'=>['server_id'=>0],'project'=>['project_id'=>$e->project_id],'environment'=>['environment_id'=>$e->id]] as $type=>$fields)
        add('shared_environment_variables',$fields+['type'=>$type,'key'=>'TEST_'.strtoupper($type),'value'=>$secret()]);
    $storage=add('s3_storages',['name'=>'Test','key'=>$secret(),'secret'=>$secret(),'bucket'=>'example','region'=>'us-east-1','endpoint'=>'https://s3.example.org']);
    $volume=add('local_persistent_volumes',$owner+['name'=>'test','mount_path'=>'/data']);
    $backup=add('scheduled_volume_backups',['backupable_type'=>App\Models\LocalPersistentVolume::class,'backupable_id'=>$volume,'frequency'=>'daily','enabled'=>false,'s3_storage_id'=>$storage]);
    add('scheduled_volume_backup_executions',['scheduled_volume_backup_id'=>$backup,'status'=>'success','finished_at'=>now()]);
    foreach(DB::table('scheduled_database_backups')->pluck('id') as $id)
        add('scheduled_database_backup_executions',['scheduled_database_backup_id'=>$id,'status'=>'success','finished_at'=>now()]);
    foreach(DB::table('scheduled_tasks')->pluck('id') as $id)
        add('scheduled_task_executions',['scheduled_task_id'=>$id,'status'=>'success','message'=>'done','finished_at'=>now()]);
    add('team_invitations',['email'=>'invite@example.org','link'=>$secret()]);
    add('oauth_identities',['user_id'=>0,'provider'=>'github','issuer'=>'https://github.com','provider_user_id'=>'example']);
    DB::table('oauth_settings')->whereProvider('github')->update(['client_id'=>'demo','client_secret'=>Str::random(32)]);
    foreach(['github','gitlab','gitea'] as $provider)
        add($provider.'_apps',['name'=>'test-'.$provider,'api_url'=>'https://example.invalid','html_url'=>'https://example.invalid','client_secret'=>$secret()]);
    $github = DB::table('github_apps')->whereName('test-github')->value('id');
    $runner=add('github_runner_configs',['server_id'=>$s,'github_app_id'=>$github,'labels'=>'["linux"]','is_enabled'=>false]);
    add('github_runner_executions',['github_app_id'=>$github,'github_runner_config_id'=>$runner,'server_id'=>$s,'trigger_workflow_job_id'=>1,'status'=>'completed']);
    $scope=['scope'=>'project','uuid'=>DB::table('projects')->find($e->project_id)->uuid];
    DB::table('team_user')->where('team_id',0)->where('role','member')->update(['access'=>json_encode([$scope+['levels'=>['read']]])]);
    add('personal_access_tokens',['tokenable_type'=>App\Models\User::class,'tokenable_id'=>0,'name'=>'Limited','token'=>hash('sha256',Str::random(40)),'abilities'=>'["read"]','scopes'=>json_encode([$scope])]);
    add('stars',['user_id'=>0,'starrable_type'=>$owner['resource_type'],'starrable_id'=>$r->id]);
    add('user_changelog_reads',['user_id'=>0,'release_tag'=>'v4.7.13','read_at'=>now()]);
    add('passkeys',['user_id'=>0,'name'=>'Import','credential_id'=>Str::random(32),'credential'=>'{}']);
    add('standalone_sqlites',$dest+['name'=>'sqlite','environment_id'=>$e->id,'image'=>'sqlite','last_online_at'=>now()]);
    add('swarm_dockers',['name'=>'swarm','network'=>'swarm','server_id'=>$s]);
    add('ssl_certificates',['server_id'=>$s,'common_name'=>'example.org','valid_until'=>now()->addDay(),'ssl_certificate'=>$secret(),'ssl_private_key'=>$secret()]);
    add('local_file_volumes',$owner+['fs_path'=>'/test.txt','mount_path'=>'/test.txt','content'=>$secret(),'fs_path_hash'=>hash('sha256','/test.txt')]);
    foreach(['standalone_postgresqls','service_databases'] as $table)
        add('activity_log',['description'=>'[{"order":2,"output":"done"},{"order":1,"output":"started "}]','properties' =>json_encode(['operation'=>'database_import','team_id'=>0,'type_uuid'=>DB::table($table)->value('uuid'),'status'=>'finished','exitCode'=>0])]);
    $dns=add('integration_tokens',['provider'=>'cloudflare','name'=>'dns','token'=>$secret(),'capabilities'=>'["dns"]']);
    $zone=add('dns_provider_zones',['integration_token_id'=>$dns,'provider_zone_id'=>'example','name'=>'example.org']);
    $record=add('managed_dns_records',['integration_token_id'=>$dns,'dns_provider_zone_id'=>$zone,'provider_record_id'=>'a','type'=>'A','name'=>'test.example.org','content'=>'192.0.2.2']);
    add('managed_dns_record_references',$owner+['managed_dns_record_id'=>$record]);
    add('image_scan_notification_states',$owner);
    foreach(['volume'=>$backup,'database'=>DB::table('scheduled_database_backups')->value('id')] as $kind=>$id){
        $base='scheduled_'.$kind.'_backup';
        add($base.'_s3_storage',[$base.'_id'=>$id,'s3_storage_id'=>$storage]);
        add($kind.'_backup_s3_replicas',['execution_id'=>DB::table($base.'_executions')->value('id'),'s3_storage_id'=>$storage]);
    }
    add('subscriptions',[]);
    add('notification_throttles',['notifiable_type'=>App\Models\Team::class,'notifiable_id'=>0,'notification'=>'deployment_success','sent_at'=>now()]);
    DB::table('password_reset_tokens')->insert(['email'=>'reset@example.org','token'=>hash('sha256',Str::random(32)),'created_at'=>now()]);
    add('scheduled_job_states',['schedule_key'=>'test']);
    add('scheduled_job_deliveries',['schedule_key'=>'test','scheduled_for'=>now(),'job_type'=>'scheduled_task','resource_id'=>DB::table('scheduled_tasks')->value('id')]);
    $image='sha256:'.str_repeat('a',64);
    $sbom=add('image_sboms',['image_id'=>$image,'server_id'=>0,'platform'=>'linux/arm64','packages'=>'[]','last_used_at'=>now()]);
    add('image_scans',$owner+['server_id'=>0,'image_id'=>$image,'image_sbom_id'=>$sbom,'deployment_queue_id'=>$queue,'image_ref'=>'demo:latest','status'=>'completed','scanned_at'=>now(),'summary'=>'{}','findings'=>'[]']);
    add('image_scan_ignores',$owner+['reason'=>'test','vulnerability_id'=>'CVE-2025-1234']);
    add('server_host_scans',['server_id'=>0,'scanned_at'=>now(),'summary'=>'{}','findings'=>'[]']);
    add('docker_cleanup_executions',['server_id'=>0,'status'=>'success']);
    add('resource_links',['source_type'=>App\Models\Application::class,'source_id'=>$r->id,'target_type'=>App\Models\Service::class,'target_id'=>DB::table('services')->value('id'),'environment_id'=>$e->id]);
    // Populate otherwise unused encrypted fields, including webhooks and disabled notification channels.
    foreach(json_decode(getenv('ENCRYPTED_COLUMNS')) as [$table,$column,$kind]){
        if(DB::table($table)->whereNotNull($column)->exists()) continue;
        $id=DB::table($table)->orderByDesc('id')->value('id');
        if($id!==null) DB::table($table)->whereId($id)->update([$column=>$kind=='x'?Crypt::encryptString('[]'):$secret()]);
    }
});
