# Parity with Coolify 4.7.13

Made by `go run ./tools/parity upstream`. A part counts only when a passing test covers it.

| Part | Covered | Partly covered | Not covered | Left out |
|---|---:|---:|---:|---:|
| API operations | 335 | 0 | 0 | 0 |
| Pages and their parts | 289 | 0 | 0 | 7 |
| Jobs | 77 | 0 | 0 | 11 |
| Notifications | 53 | 0 | 0 | 2 |
| Commands | 24 | 0 | 0 | 19 |
| MCP tools | 84 | 0 | 0 | 0 |
| Files with tests | 1410 | 88 | 3 | 112 |

## Pages and their parts: left out (7)

- `Livewire/Admin/Index.php`: administration of Coolify Cloud
- `Livewire/Concerns/InteractsWithCloudflareDomainConnect.php`: only Coolify Cloud is registered with Cloudflare for Domain Connect
- `Livewire/Dev/LivewireRequestFailurePreview.php`: Livewire development preview
- `Livewire/Subscription/Actions.php`: sells Coolify Cloud
- `Livewire/Subscription/Index.php`: sells Coolify Cloud
- `Livewire/Subscription/PricingPlans.php`: sells Coolify Cloud
- `Livewire/Subscription/Show.php`: sells Coolify Cloud

## Jobs: left out (11)

- `Jobs/CheckRestoredServerIpJob.php`: reactivates a paid Coolify Cloud subscription
- `Jobs/CleanupLivewireTemporaryUploads.php`: no Livewire temporary upload store, multipart files are removed when requests end
- `Jobs/CleanupStaleMultiplexedConnections.php`: Go SSH connections close on idle timeout and have no OpenSSH socket files
- `Jobs/EndRedisSessionsJob.php`: sessions use SQLite
- `Jobs/RefreshImageScanSummariesJob.php`: it stores counts for the team page, and Go counts them when it shows the page
- `Jobs/ServerLimitCheckJob.php`: enforces Coolify Cloud subscription limits
- `Jobs/StripeProcessJob.php`: sells Coolify Cloud
- `Jobs/SubscriptionCheckoutReminderJob.php`: sells Coolify Cloud
- `Jobs/SubscriptionInvoiceFailedJob.php`: sells Coolify Cloud
- `Jobs/UpdateStripeCustomerEmailJob.php`: Coolify Cloud billing
- `Jobs/VerifyStripeSubscriptionStatusJob.php`: sells Coolify Cloud

## Notifications: left out (2)

- `Notifications/Server/ForceDisabled.php`: enforces Coolify Cloud subscription limits
- `Notifications/Server/ForceEnabled.php`: enforces Coolify Cloud subscription limits

## Commands: left out (19)

- `Console/Commands/CleanupRedis.php`: queue and sessions use SQLite
- `Console/Commands/ClearGlobalSearchCache.php`: search has no persistent result cache
- `Console/Commands/Cloud/CleanupUnsubscribedTeams.php`: Coolify Cloud subscriptions
- `Console/Commands/Cloud/CleanupUnverifiedUsers.php`: Coolify Cloud account cleanup
- `Console/Commands/Cloud/CloudFixSubscription.php`: sells Coolify Cloud
- `Console/Commands/Cloud/ExportUsers.php`: Coolify Cloud account export
- `Console/Commands/Cloud/RestoreDatabase.php`: Coolify Cloud only
- `Console/Commands/Cloud/SyncStripeSubscriptions.php`: sells Coolify Cloud
- `Console/Commands/Dev.php`: Laravel development setup
- `Console/Commands/Generate/OpenApi.php`: PHP annotations and development tooling
- `Console/Commands/Generate/Services.php`: the maintainers of Coolify build their catalog with it
- `Console/Commands/GenerateTestingSchema.php`: Laravel test database tooling
- `Console/Commands/HorizonManage.php`: queue workers run in the Go process
- `Console/Commands/ManageDevelopmentQemuVmCommand.php`: development VM tooling
- `Console/Commands/Migration.php`: SQLite schema is initialized directly on open
- `Console/Commands/NotifyDemo.php`: development demo, use the test button of a notification channel
- `Console/Commands/SeedDevelopmentQemuServerCommand.php`: seeds a development machine
- `Console/Commands/SeedDevelopmentTraefikCertificatesCommand.php`: seeds development certificates
- `Console/Commands/UpdateServiceVersions.php`: the maintainers of Coolify update their templates with it

## Files with tests: not covered (3)

- `tests/Feature/SshMultiplexingLockTest.php` TestSSH TestPooledSessions
- `tests/Feature/StandaloneSqliteTest.php` TestSQLite TestEnginePages TestRestoreScripts TestSQLiteDump TestDatabaseDefaults TestLiveEngines
- `tests/Feature/StartClickhouseVolumesTest.php` TestClickhouseVolume TestClickhouseDataVolume TestLiveStorages

## Files with tests: partly covered, and what no test here shows (88)

- `tests/Feature/Access/AccessPoliciesTest.php`: one policy that combines a hidden domain conflict with a grant on a tag
- `tests/Feature/AdvisorySecurityRegressionTest.php`: the number of answers when one delivery matches applications of several teams
- `tests/Feature/Api/ApplicationSettingsApiTest.php`: that a refused update keeps every setting, for each setting
- `tests/Feature/ApiDeploymentPermissionsTest.php`: a write and deploy token for each way to create a service or database
- `tests/Feature/ApiTokenTeamLifecycleSecurityTest.php`: that tokens survive a new owner and a password change
- `tests/Feature/ApplicationComposeInjectionValidationTest.php`: that the log of a refused deployment has the reason only once
- `tests/Feature/ApplicationDomainsTest.php`: drafts of a domain dialog, which here saves one form; an unknown port gives a note, not a question
- `tests/Feature/ApplicationParserDockerComposeDomainsTest.php`: removal of the magic variable of a port when its domain goes
- `tests/Feature/ApplicationPreviewApiTest.php`: every domain conflict between previews
- `tests/Feature/ApplicationPreviewSettingsTest.php`: the tag of a preview after another one is deleted
- `tests/Feature/ApplicationSettingsAuditTest.php`: the event of each single switch, and none for a refused one
- `tests/Feature/ApplicationSourceCrossTeamTest.php`: two updates of a pinned key at once
- `tests/Feature/AuditEventResourceTeamAfterTeamSwitchTest.php`: here a page of another team is refused after a switch, so it makes no event
- `tests/Feature/AuditEventsTest.php`: every event of Coolify by name
- `tests/Feature/Authorization/ApplicationCommandAndConfigVisibilityTest.php`: that an owner saves each hidden command back unchanged
- `tests/Feature/BuildServerFallbackPolicyTest.php`: additional servers and restarts under each policy
- `tests/Feature/CloneServiceVolumeDataTest.php`: one copy of a service with its volumes on a real server
- `tests/Feature/CloneVolumeDataSourceSafetyTest.php`: the notification of each failure
- `tests/Feature/ComposeContentVolumeConfinementTest.php`: a path outside from each form and import
- `tests/Feature/ComposeParentBindPathTest.php`: administrators with old paths
- `tests/Feature/ComposeVolumeDriverOptionsTest.php`: copied entries of volumes made before driver options were kept
- `tests/Feature/ContainerFilesystemServiceTest.php`: each fault of the helper container for images without a shell
- `tests/Feature/ContainerNameShellQuotingTest.php`: each mode of a task
- `tests/Feature/ContainerOwnerUuidLabelsTest.php`: the label in every kind of generated file
- `tests/Feature/ContentFilesBeforeComposeUpTest.php`: the order on additional servers and with a preserved repository
- `tests/Feature/DatabaseImportFormResourceTeamTest.php`: the form after a switch of the team
- `tests/Feature/EnvironmentVariable/AutocompleteResourceTeamTest.php`: suggestions after a switch of the team
- `tests/Feature/GithubRunnerSettingsTest.php`: restrictions of an existing runner group, and the form of a new App for runners
- `tests/Feature/ImageScan/DeploymentGateTest.php`: rollbacks and previews on several servers
- `tests/Feature/ImageScan/DeploymentSurfacesTest.php`: the scan line in the comment of a pull request
- `tests/Feature/ImageScan/FleetVulnerabilitiesTest.php`: the number of queries
- `tests/Feature/ImageScan/ScanSettingsTest.php`: the name of the level that a value comes from
- `tests/Feature/ImageScan/SecurityPageTest.php`: that a failed update of a service puts every image back
- `tests/Feature/ImageScan/ServerImageScanningTest.php`: the message of each failure
- `tests/Feature/ImageScan/VulnerabilitiesPageTest.php`: the filters of the package list
- `tests/Feature/Livewire/ConfigurationCheckerTest.php`: a dialog that was open during another change
- `tests/Feature/Livewire/Project/Application/AdvancedCertificateResolverTest.php`: new labels right after a change of the resolver
- `tests/Feature/Livewire/Project/Application/AdvancedContainerNamingTest.php`: a used prefix from each form
- `tests/Feature/ManagedDnsRecordEditReleaseTest.php`: a release and a new use of the same name at once
- `tests/Feature/Mcp/McpDataToolsTest.php`: another team for each tool
- `tests/Feature/Mcp/McpOperationsToolsTest.php`: another team for each tool
- `tests/Feature/Mcp/McpReadToolsTest.php`: the last page of each list
- `tests/Feature/Mcp/McpServerToolsTest.php`: failures of each tool
- `tests/Feature/NonRootDataDirectoryCommandsTest.php`: the write of each file of a service without root
- `tests/Feature/OauthControllerTest.php`: the claims of each provider; accounts from before identities were stored
- `tests/Feature/OidcOauthControllerTest.php`: each failure of a callback
- `tests/Feature/PendingResourceCreationAuthorizationTest.php`: a grant that ends while the form is open
- `tests/Feature/PersistentStorageVolumesLayoutTest.php`: the form on Swarm
- `tests/Feature/PreviewDomainPortOverridesTest.php`: drafts of the dialog, which here saves one form
- `tests/Feature/ProcessGithubPullRequestWebhookTest.php`: changed files after the first 100
- `tests/Feature/PushServerUpdateJobLastOnlineTest.php`: a partial report together with a missing database proxy
- `tests/Feature/QueueApplicationDeploymentCommitTest.php`: that a rollback makes one event only
- `tests/Feature/S3StorageMinioClientResolveTest.php`: the choice between IPv4 and IPv6, which rclone makes here
- `tests/Feature/ScheduleOnOneServerTest.php`: the spread of downloads over the hour, because this program downloads nothing by itself
- `tests/Feature/ScheduledJobManagerDispatchTest.php`: dispatchers in several processes, which one process does not need
- `tests/Feature/Security/ApiSensitiveFieldsTest.php`: the answer of each write
- `tests/Feature/Security/AuditLogTest.php`: a failure of each provider
- `tests/Feature/Security/CommandInjectionSecurityTest.php`: each command field alone
- `tests/Feature/ServerDeleteAdditionalDestinationTest.php`: the text of the dialog
- `tests/Feature/ServerDeleteResourcesTest.php`: the 24 hours before the cleanup takes a server that stays deleted
- `tests/Feature/ServerDockerRegistriesTest.php`: a form that a provider or a saved login fills in
- `tests/Feature/ServerManagementOwnershipTest.php`: each conflict of two owners
- `tests/Feature/ServerSettingsAuditTest.php`: the event of each setting
- `tests/Feature/ServerStorageSaveDispatchTest.php`: a save that is rolled back
- `tests/Feature/Team/ActiveTeamPersistenceTest.php`: a session that acts as another user, which is a part of Coolify Cloud
- `tests/Feature/TrafficAnalytics/AnalyticsFormattingTest.php`: images of flags and of sites, which this program does not load from others
- `tests/Feature/TrafficAnalytics/ApplicationAnalyticsTest.php`: an application without a destination
- `tests/Feature/TrafficAnalytics/ServerSettingTrafficTest.php`: the default of each role of a server
- `tests/Feature/TrafficAnalytics/TraefikLogrotateSidecarTest.php`: labels that the user gave to the proxy itself
- `tests/Golden/ApplicationsGoldenTest.php`: the free slot after a build server was lost
- `tests/Unit/ApplicationDeploymentErrorLoggingTest.php`: a failure without a message
- `tests/Unit/ApplicationDeploymentRailpackConfigTest.php`: every secret of a build
- `tests/Unit/DockerComposePreserveRepositoryStartCommandTest.php`: the folder of each start command
- `tests/Unit/HasRepositoryDetectionTest.php`: changes in the form after a scan
- `tests/Unit/ParseCommandsByLineForSudoTest.php`: scripts of Coolify that do not exist here
- `tests/Unit/ProxyHelperTest.php`: the networks bridge and none, which the proxy does not join here
- `tests/Unit/ServerBackoffTest.php`: a timeout of a whole job, because a check has one time limit here
- `tests/Unit/Services/FleetMetricsAggregatorRankingTest.php`: the limit of the list
- `tests/Unit/UpdateCoolifyTest.php`: the update script of Coolify, because this program replaces its own file
- `tests/Unit/WebdavFilesystemAdapterTest.php`: the protocol, which rclone speaks here
- `tests/v4/Browser/ApiTokenEditTest.php`: the button that cancels
- `tests/v4/Browser/ApiTokenPermissionHelperTest.php`: that help is above the dialog, in a browser
- `tests/v4/Browser/ApplicationConfigurationTest.php`: lists over a page that scrolls, in a browser
- `tests/v4/Browser/AuthorizationTest.php`: the same in a browser
- `tests/v4/Browser/DeployCanvasTest.php`: a flow of cards; here the canvas shows the environment, and a form below it adds the resource
- `tests/v4/Browser/ProjectAndServerTest.php`: a new search each time the list opens, in a browser
- `tests/v4/Browser/ServiceConfigurationTest.php`: the same in a browser
- `tests/v4/Browser/SidebarScrollTest.php`: a low window, in a browser

## Files with tests: left out (112)

- `tests/Feature/AddServerTimingHeadersTest.php`: Laravel debug toolbar
- `tests/Feature/AdminAccessAuthorizationTest.php`: Coolify Cloud administration
- `tests/Feature/AdminSubscriptionStatusTest.php`: Coolify Cloud administration
- `tests/Feature/ApplicationSeederTest.php`: development sample data
- `tests/Feature/AtomicFilesystemTest.php`: compiled Go has no Laravel route or configuration caches
- `tests/Feature/AuditEventIndexMigrationTest.php`: no Laravel migration runner or migration ledger
- `tests/Feature/BladeTemplatesCompileTest.php`: no Blade compiler
- `tests/Feature/CleanupUnsubscribedServersTest.php`: Coolify Cloud only
- `tests/Feature/CleanupUnsubscribedTeamsCommandTest.php`: Coolify Cloud account administration
- `tests/Feature/CleanupUnverifiedUsersCommandTest.php`: Coolify Cloud account cleanup
- `tests/Feature/ClearUncheckedHealthCheckResponseTextsMigrationTest.php`: one-time Laravel data migration before the supported import version
- `tests/Feature/CloudExportUsersCommandTest.php`: Coolify Cloud only
- `tests/Feature/CloudflareDomainConnectTest.php`: signed Domain Connect links require Coolify Cloud
- `tests/Feature/ComposeWebsocketDomainSchemeTest.php`: one-time Laravel data migration before the supported import version
- `tests/Feature/ContainerRoleScriptTest.php`: s6 development container roles
- `tests/Feature/DatabaseReplicaConfigTest.php`: single SQLite store without PostgreSQL replicas
- `tests/Feature/DatabaseStartActivityLoggingTest.php`: activity logging is unconditional
- `tests/Feature/DecryptWithoutClassesTest.php`: no PHP object deserialization
- `tests/Feature/DefaultLogChannelRotationTest.php`: Laravel daily file channel, Jangada logs to stderr
- `tests/Feature/DeploymentHorizonJobActiveTest.php`: SQLite replaces Redis and Horizon
- `tests/Feature/DevHelperVersionValidationTest.php`: Coolify development tooling
- `tests/Feature/DevHostDockerPathTest.php`: Coolify development tooling
- `tests/Feature/DevScriptTest.php`: Coolify development tooling
- `tests/Feature/DevelopmentQemuVmTest.php`: Coolify development tooling
- `tests/Feature/EnvironmentVariable/ConvertContainerEnvsToArrayTest.php`: PostgreSQL instance backup container introspection
- `tests/Feature/ExceptionRendererTest.php`: Laravel debug renderer and development preview
- `tests/Feature/HealthcheckPendingMigrationsTest.php`: SQLite migrations finish before HTTP starts
- `tests/Feature/HelpFeedbackTest.php`: Coolify Cloud support API
- `tests/Feature/Helpers/ConvertArraysTest.php`: PHP collections and array type inspection
- `tests/Feature/HorizonConfigurationTest.php`: SQLite replaces Redis and Horizon
- `tests/Feature/HorizonJobReservedListenerTest.php`: SQLite replaces Redis and Horizon
- `tests/Feature/InitLegacyLogCompressionTest.php`: one-time compression of laravel.log
- `tests/Feature/JeanRunScriptTest.php`: Jean development launcher
- `tests/Feature/Jobs/CleanupRedisTest.php`: SQLite replaces Redis and Horizon
- `tests/Feature/Jobs/ScheduledJobManagerStaleLockTest.php`: Redis lock TTL
- `tests/Feature/LivewireRequestFailurePreviewTest.php`: Livewire testing route
- `tests/Feature/LivewireTemporaryUploadLimitTest.php`: Livewire temporary signed upload store
- `tests/Feature/LocalFileVolumesUniqueIndexMigrationTest.php`: rollback to the old PostgreSQL schema
- `tests/Feature/LockedDomainRowsAndDockerImagesTest.php`: Livewire hydration of client-side model properties; Jangada loads domain rows and image lists on the server
- `tests/Feature/LogDrain/RemoveHighlightLogDrainMigrationTest.php`: upgrade of legacy Highlight drain installations
- `tests/Feature/ModalConfirmationAttributesTest.php`: Livewire model attributes
- `tests/Feature/ModalInputAttributesTest.php`: Livewire model attributes
- `tests/Feature/NormalizeIpv6ServerIpsMigrationTest.php`: one-time Laravel data migration before the supported import version
- `tests/Feature/PopulateSshKeysDirectorySeederTest.php`: PHP-FPM development seeder
- `tests/Feature/PostgresUpgradeScriptTest.php`: Coolify PostgreSQL upgrade
- `tests/Feature/PreserveComposeNullMigrationTest.php`: Laravel migration of existing Compose rows
- `tests/Feature/ProjectSeederTest.php`: Laravel development seeder
- `tests/Feature/ProjectViewControlsStyleTest.php`: empty PHP file
- `tests/Feature/QueueRoutingTest.php`: no Horizon queues
- `tests/Feature/ReiconSpriteTest.php`: Blade Reicon sprite
- `tests/Feature/ReverbAndTerminalPackagingTest.php`: Reverb and separate terminal container packaging
- `tests/Feature/ReverbOpenFileLimitTest.php`: Reverb and separate terminal container packaging
- `tests/Feature/SentinelMandatoryMigrationTest.php`: one-time Laravel migration of existing installations
- `tests/Feature/Server/ServerSettingWasChangedTest.php`: Eloquent wasChanged tracking
- `tests/Feature/ServerLimaStartCommandTest.php`: development environment and Laravel seeders
- `tests/Feature/ServerLimitCheckJobTest.php`: Coolify Cloud subscription limits
- `tests/Feature/ServerSeederTest.php`: development environment and Laravel seeders
- `tests/Feature/ServiceTemplateGitTimestampTest.php`: upstream template release generator
- `tests/Feature/SftpConnectionTest.php`: phpseclib packet, signal and temporary key handling is replaced by Go SSH transport and streamed file transfers.
- `tests/Feature/SshFileOwnershipTest.php`: no shared root/PHP worker SSH directory. The single process owns key files and stores host trust in SQLite.
- `tests/Feature/StripeWebhookSecurityTest.php`: Coolify Cloud billing
- `tests/Feature/Subscription/CancelSubscriptionActionsTest.php`: Stripe subscriptions
- `tests/Feature/Subscription/CreateCheckoutSessionTest.php`: Stripe subscriptions
- `tests/Feature/Subscription/FindOpenStripeSubscriptionsTest.php`: no Stripe subscriptions
- `tests/Feature/Subscription/RefundSubscriptionTest.php`: Coolify Cloud subscriptions
- `tests/Feature/Subscription/ResumeSubscriptionTest.php`: Coolify Cloud subscriptions
- `tests/Feature/Subscription/StripeProcessJobTest.php`: Coolify Cloud billing
- `tests/Feature/Subscription/SubscriptionActionsAuthorizationTest.php`: Coolify Cloud billing
- `tests/Feature/Subscription/SubscriptionActionsTest.php`: Coolify Cloud billing
- `tests/Feature/Subscription/SubscriptionInvoiceFailedJobTest.php`: Coolify Cloud billing
- `tests/Feature/Subscription/SubscriptionPricingPageTest.php`: Coolify Cloud billing
- `tests/Feature/Subscription/SyncStripeSubscriptionsActionTest.php`: Coolify Cloud billing
- `tests/Feature/Subscription/TeamSubscriptionEndedTest.php`: Coolify Cloud billing
- `tests/Feature/Subscription/UnsubscribedProfileAccessTest.php`: Coolify Cloud billing
- `tests/Feature/Subscription/UpdateSubscriptionQuantityTest.php`: Coolify Cloud subscriptions
- `tests/Feature/Subscription/VerifyStripeSubscriptionStatusJobTest.php`: no Stripe subscriptions
- `tests/Feature/SubscriptionEndedAtTest.php`: Coolify Cloud billing
- `tests/Feature/SuppressHorizonJobFailuresTest.php`: SQLite replaces Redis and Horizon
- `tests/Feature/TeamOwnerBackfillMigrationTest.php`: migration of legacy PostgreSQL team memberships
- `tests/Feature/TeamSeederTest.php`: development fixture seeders
- `tests/Feature/TeamServerLimitTest.php`: Coolify Cloud subscription server limit
- `tests/Feature/TerminalAuthIpsRouteTest.php`: tells the separate Node terminal server which hosts it may open, and here the program opens them
- `tests/Feature/TraefikCertificateResolverMigrationTest.php`: imports require Coolify 4.7.13 dumps with the Traefik resolver migration already applied
- `tests/Feature/UserSeederTest.php`: development fixture seeders
- `tests/Feature/V5CleanupTest.php`: no archived Coolify v5 prototypes
- `tests/Golden/GoldenDecoderTest.php`: PHP golden test decoder
- `tests/Unit/BladeComponentAttributeDirectiveTest.php`: no Blade compiler
- `tests/Unit/ClassReferenceCaseTest.php`: PHP autoloading
- `tests/Unit/DatabaseReadWriteHostConfigTest.php`: single SQLite store without PostgreSQL replicas
- `tests/Unit/DeploymentExceptionTest.php`: Laravel exception reporting and exception chaining
- `tests/Unit/DevHelperScriptTest.php`: Coolify development tooling
- `tests/Unit/HelperSyntaxTest.php`: PHP syntax
- `tests/Unit/ImageScan/SeverityTokenContrastTest.php`: upstream CSS token definitions
- `tests/Unit/InsecurePrngArchTest.php`: static PHP architecture test for rand and mt_rand
- `tests/Unit/InstallScriptDockerDaemonConfigTest.php`: installer for the Coolify container stack
- `tests/Unit/InstallScriptRockyDockerRepoTest.php`: installer for the Coolify container stack
- `tests/Unit/InstallScriptTerminalUiTest.php`: installer for the Coolify container stack
- `tests/Unit/LivewireSyncDataAuthorizationTest.php`: Livewire syncData helpers
- `tests/Unit/MinioClientPackagingTest.php`: development Docker image packaging
- `tests/Unit/PathTraversalSecurityTest.php`: no restore event paths, cleanup uses locally generated directory
- `tests/Unit/ProductionImageWorkflowTest.php`: Coolify release workflow
- `tests/Unit/RayRemovalTest.php`: Ray development tool
- `tests/Unit/RestoreJobFinishedNullServerTest.php`: Laravel RestoreJobFinished broadcasts replaced by polling
- `tests/Unit/ScheduledJobManagerLegacyPayloadTest.php`: serialized legacy Laravel jobs
- `tests/Unit/ScheduledJobManagerLockTest.php`: one scheduler and durable SQLite job reservations replace Laravel overlap middleware
- `tests/Unit/ServerQueryScopeTest.php`: Eloquent query scope
- `tests/Unit/StackCoupledTestsGuardTest.php`: PHP test source guard
- `tests/Unit/UpgradePostgresScriptTest.php`: shell upgrade of the Coolify container stack
- `tests/Unit/UpgradeScriptContainerStartTest.php`: shell upgrade of the Coolify container stack
- `tests/Unit/UpgradeScriptCoolifyNetworkTest.php`: shell upgrade of the Coolify container stack
- `tests/Unit/UpgradeScriptPullRetryTest.php`: shell upgrade of the Coolify container stack
- `tests/v4/Browser/CancelAndDeleteAccountTest.php`: Stripe subscription cancellation
