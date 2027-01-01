"""RAVEN's own compact word lists for discovery (content, API routes, inputs, hosts).

Hand-picked from general knowledge of common frameworks and ordered by how often an entry
is worth a request, so a small budget can simply take the head of a list. Every function
returns a fresh list of unique strings. Words whose plain GET usually *does* something
(logout, delete, shutdown ...) are left out on purpose.
"""
from __future__ import annotations

_PATHS = """
robots.txt admin api login .git/HEAD .env dashboard .well-known/security.txt sitemap.xml graphql backup config uploads
static assets swagger-ui.html swagger.json openapi.json api-docs actuator server-status .git/config phpinfo.php
wp-login.php wp-json administrator test dev staging debug console internal private health status metrics files docs
upload account accounts profile user users manage register signup signin auth oauth sso portal management admin.php
admin/login login.php index.php index.html info.php config.php config.json package.json .htaccess .DS_Store
.svn/entries .gitignore .github docker-compose.yml Dockerfile composer.json composer.lock package-lock.json web.config
crossdomain.xml clientaccesspolicy.xml security.txt asset-manifest.json .well-known/openid-configuration
.well-known/oauth-authorization-server .well-known/oauth-protected-resource .well-known/jwks.json
.well-known/assetlinks.json .well-known/apple-app-site-association actuator/env actuator/health actuator/mappings
actuator/beans actuator/configprops actuator/loggers actuator/httptrace actuator/gateway/routes env jolokia h2-console
druid/index.html swagger swagger-ui swagger-ui/index.html swagger/v1/swagger.json swagger.yaml openapi.yaml openapi
v2/api-docs v3/api-docs v1 api/v1 api/v2 api/v3 api/swagger.json api/openapi.json api/docs api/health api/status
api/version api/config api/users api/graphql redoc rest services soap ws rpc graphiql playground backups backup.zip
old new tmp temp bak conf configs configuration log reports report lib libs inc includes src source dist vendor
modules plugins themes templates scripts js css img images fonts backup.sql backup.tar.gz dump.sql db.sql database.sql
archive export db database sql data storage logs error.log access.log debug.log app.log settings settings.json
configuration.php config.yml config.yaml config.php.bak appsettings.json appsettings.Development.json
application.properties application.yml .env.local .env.production .env.example .env.bak .npmrc .bash_history
.aws/credentials .vscode/settings.json .vscode/sftp.json Jenkinsfile README.md CHANGELOG.md version version.json build
wp-admin wp-content wp-config.php.bak wp-content/uploads wp-content/debug.log xmlrpc.php wp-json/wp/v2/users
user/login phpmyadmin adminer.php webmail phpinfo test.php example qa uat beta alpha preview stage legacy telescope
horizon storage/logs/laravel.log vendor/composer/installed.json _profiler app_dev.php rails/info/routes __debug__
media elmah.axd trace.axd web.config.bak cgi-bin server-info nginx_status stub_status fpm-status balancer-manager
jenkins wiki kibana grafana prometheus consul v1/agent/self vault eureka nacos solr solr/admin/cores _cat/indices
_cluster/health rabbitmq healthz readyz ping monitor jmx-console manager/html examples/servlets system/console
libs/granite/core/content/login.html content bin/querybuilder.json _next _next/static main.js app.js main.js.map cache
upload.php file download downloads attachments documents invoices order cart checkout shop products catalog search
blog news page pages about contact help faq support partners customer customers employees organization billing payment
payments subscription subscriptions transactions password forgot-password reset-password change-password invite
session sessions token tokens keys oauth/authorize oauth/token oauth2 oauth/applications saml auth/login realms/master
webhook webhooks callback integrations notifications messages socket.io proxy redirect gateway analytics stats audit
queue tasks tools resources import install install.php setup setup.php upgrade update.php superadmin backoffice cms
control panel admin-panel adminpanel sysadmin admin/dashboard admin/users admin/config admin/settings admin/logs
feature-flags app apps mobile sitemap_index.xml feed intranet extranet partner developer developers client clients
member members team teams staff employee agent agents store product categories category posts events forum community
jobs careers activity history usage plans pricing wallet secure 2fa verify activate invitations hooks connect node
nexus sonar traefik flower sidekiq common shared resource misc sample samples examples demo sandbox tests testing
yarn.lock manifest.json service-worker.js LICENSE README readme.html wp-includes _nuxt artisan
"""

_API_ROUTES = """
users me users/me accounts v1/users api/users api/v1/users health status version config auth/login auth/me auth/token
auth/session login session sessions token profile admin admin/users admin/config admin/stats users/1 accounts/1 orders
orders/1 products products/1 customers customers/1 invoices invoices/1 payments payments/1 organizations
organizations/1 orgs teams members groups projects projects/1 workspaces tenants companies roles permissions scopes
policies keys api-keys apikeys tokens secrets credentials webhooks integrations settings features feature-flags flags
plans pricing subscriptions billing transactions wallet balance files files/1 uploads documents images media
attachments exports imports reports downloads search query graphql events logs audit audit-logs activity notifications
messages conversations comments items posts posts/1 articles categories tags catalog cart checkout coupons devices
sessions/current users/search users/list users/count users/1/orders users/1/roles users/1/permissions internal
internal/users internal/health internal/config debug private public test metrics info ping healthz ready docs
openapi.json swagger.json swagger v1 v2 v3 schema routes jobs tasks queues tickets cases oauth/token oauth/clients
oauth/userinfo sso saml/metadata invitations invites verify stats analytics dashboard usage limits quotas
"""

_PARAMS = """
id page q search query url redirect next return file path name user user_id userId email token key type action
callback debug test admin limit offset sort order lang cmd data format view template include source src dest
destination redirect_uri redirect_url return_url returnUrl return_to returnTo continue goto target to from uri link
host domain site ref referer referrer back success_url cancel_url error_url callback_url webhook webhook_url image_url
img image avatar logo feed proxy fetch load open document doc filename file_name filepath folder dir directory root
download upload attachment content text body html message msg comment title description subject value val username
login password pass new_password old_password otp code pin secret api_key apikey api-key access_token refresh_token
id_token auth auth_token session session_id sessionid sid csrf csrf_token xsrf_token state nonce client_id
client_secret response_type response_mode grant_type scope prompt code_challenge code_verifier audience uid uuid guid
account account_id accountId customer_id customerId org_id orgId organization organization_id team_id teamId group_id
groupId project project_id projectId workspace workspace_id tenant tenant_id tenantId company_id owner_id member_id
profile profile_id parent parent_id item item_id itemId product product_id productId order_id orderId payment_id
subscription_id plan_id category_id post_id report_id document_id file_id fileId ticket_id event_id job_id task_id
role roles role_id permission permissions is_admin isAdmin is_staff level access status enabled hidden public private
preview dev env environment config settings setting mode verbose trace log logs show json xml pdf output export import
type_id kind method op operation func function do act step process run exec execute command shell ping ip addr address
port server hostname dns filter filters where field fields select columns column sort_by sortBy orderby order_by
sort_order direction asc desc per_page perPage page_size pageSize size count start end skip max min first last cursor
after before since until date date_from date_to start_date end_date from_date to_date timestamp timezone price amount
total currency discount coupon coupon_code promo_code locale language first_name firstname firstName last_name
lastname lastName display_name layout js color module controller component plugin form option options param params
args class object model entity table db sql expand embed include_deleted deleted archived with populate depth version
cache nocache no_cache refresh reload _ signature sig jsonp cb callback_function origin utm_source utm_medium
utm_campaign partner source_id invite_code referral referral_code activation_code reset_token force override bypass
skip_validation validate strict dry_run sandbox internal beta feature features flag flags email_id recipient
redirect_to forward forward_url ReturnUrl RelayState SAMLRequest SAMLResponse pgtUrl _method __proto__ constructor
"""

_HEADERS = """
X-Forwarded-Host X-Forwarded-For X-Forwarded-Proto X-Original-URL X-Rewrite-URL X-Forwarded-Scheme X-Host
X-Forwarded-Server X-Real-IP X-Forwarded-Port X-Forwarded-Prefix X-Forwarded-Path X-HTTP-Method-Override
X-Original-Host Forwarded True-Client-IP CF-Connecting-IP X-Client-IP X-Originating-IP X-Remote-IP X-Remote-Addr
X-Custom-IP-Authorization Client-IP Via X-Debug X-Debug-Token X-Test X-Env X-Internal X-Internal-Request X-Admin
X-Role X-User X-User-Id X-User-Email X-Authenticated-User X-Remote-User X-Tenant-Id X-Org-Id X-Forwarded-User
X-Api-Version X-Version X-Feature-Flags X-Preview X-Country-Code X-HTTP-Method X-Method-Override Front-End-Https
X-Url-Scheme X-Requested-With X-Original-URI X-Forwarded-Uri X-Backend X-Upstream Accept-Language Origin Referer
User-Agent X-Callback-Url X-Correlation-Id X-Request-Id
"""

_SUBDOMAINS = """
www api dev staging test admin app mail portal beta stage auth login cdn static assets dashboard m mobile blog shop
store support help docs status vpn remote sso id accounts account my internal intranet git gitlab jenkins jira
confluence grafana kibana ci demo sandbox uat qa preprod prod api-dev api-staging api-test dev-api staging-api
test-api api2 api1 apis api-v2 v1 v2 rest graphql gateway gw api-gateway backend backoffice manage manager management
console control panel webmail smtp imap email ftp sftp files file upload uploads download downloads media proxy lb
edge origin origin-www web old new legacy archive backup backups db database mysql postgres redis mongo elastic
elasticsearch es search sql data warehouse bi analytics metrics monitor monitoring prometheus alertmanager sentry logs
log logging splunk graylog docker registry harbor k8s kubernetes rancher argocd argo helm vault consul nexus
artifactory sonar sonarqube repo bitbucket build deploy runner airflow jupyter notebook rabbitmq mq queue partner
partners vendor supplier client clients customer customers reseller agents pay payment payments billing invoice
checkout cart order orders wallet secure bank finance crm erp hr sap oracle salesforce helpdesk desk ticket tickets
servicedesk chat voip events calendar news forum community wiki kb learn marketing link dev1 dev2 test1 test2 stage1
stage2 staging1 staging2 qa1 qa2 uat1 development testing integration load preview canary nightly alpha release next
labs research playground poc idp iam oauth okta adfs saml ldap ad keycloak identity login-dev signin signup profile
mobile-api m-api app-api app1 app2 apps ws wss socket websocket realtime notifications notify webhook webhooks hooks
us eu uk de fr us-east us-west eu-west global cloud s3 storage bucket minio aws office bastion jump fw firewall report
reports reporting stats status-page health cms wp wordpress events-api collector ingest telemetry developer developers
sdk swagger openapi docs-api corp extranet employee employees staff
"""


def _unique(text: str) -> list:
    return list(dict.fromkeys(text.split()))


def paths() -> list:
    """Files and directories worth a request on any web server (no leading slash)."""
    return _unique(_PATHS)


def api_routes() -> list:
    """API resource routes relative to an API root, ``1`` standing for an id."""
    return _unique(_API_ROUTES)


def params() -> list:
    """Query / form / JSON parameter names."""
    return _unique(_PARAMS)


def headers() -> list:
    """Request header names that applications and proxies sometimes act on."""
    return _unique(_HEADERS)


def subdomains() -> list:
    """Host labels to put in front of a domain."""
    return _unique(_SUBDOMAINS)
