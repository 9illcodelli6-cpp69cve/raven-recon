---
name: ruby-source-audit
description: Load when the code under review is Ruby, whether Rails, Sinatra, a gem or a Sidekiq worker. Goes through metaprogramming with user strings, line-based regex anchors, strong parameters and skipped callbacks.
pack: code-report
mode: offline
when: file:ruby
cwe: CWE-94, CWE-502, CWE-915, CWE-89
tools: routes
---
# Ruby Source Audit

## Purpose
Ruby makes it easy to call, build or load things by name. Look for request strings that pick the method, class, template or column, and for Rails safeguards that one controller has switched off.

## Boundaries
- Do not run `bundle install`, `rake` or `rails console` on supplied code: gemspecs and Rakefiles execute on load.
- `config/master.key`, `secret_key_base` or `credentials.yml.enc` in the tree: record the location, decrypt nothing, tell the operator.

## Workflow
1. `config/routes.rb` is the map. Note `resources` without `only:`, `match via: :all`, mounted engines (Sidekiq web, GraphiQL, admin) and the constraint protecting them.
   `raven-active routes ./src` resolves `routes.rb` and the `before_action` lines of Rails controllers into one table.
2. Callback chain per controller: `before_action :authenticate!`, then every `skip_before_action`, `only:` and `except:` list. Actions added later are easily missing from an `only:` list. In API controllers look for a different base class.
3. Loading records: `Model.find(params[:id])` against `current_user.models.find(...)`. With Pundit look for `verify_authorized` in an `after_action`; with CanCanCan for `load_and_authorize_resource`.
4. Nil and type tricks: `find_by(reset_token: params[:token])` with an absent token matches a row where the column is NULL; JSON bodies deliver integers, booleans and arrays where a form gave strings; `params[:x].present?` versus comparison.
5. Strong parameters: `permit!`, `params.to_unsafe_h`, and `permit(:role, :account_id, :admin)`. Nested `_attributes` with `_destroy` or a foreign `id`.
6. By-name calls:
   - `send`, `public_send`, `constantize`, `const_get`, `instance_variable_set`
   - `render params[:page]`, `render inline:`, `ERB.new(text)`
   - `Marshal.load`, `YAML.unsafe_load`, and `YAML.load` on Psych older than 4; `Oj.load` in object mode
7. SQL through ActiveRecord: interpolation in `where`, `joins`, `group`, `having`, `pluck`, `find_by_sql`; `order(params[:sort])` is filtered by Rails but `Arel.sql(...)` turns that off.
8. Regex: `^` and `$` match at every line, so `/^[a-z]+$/` accepts `abc\nanything`. Ruby needs `\A` and `\z`. Rails demands `multiline: true` for such validations; search for that flag.
9. Shell, files, network: backticks and `system("x #{y}")`, `Open3` with one string, `Kernel#open` with a leading `|` (deprecated in 3.3, removed in 4.0, so check the version), `URI.open`, `send_file`, `File.join` with `..`.
10. Output: `raw`, `html_safe`, `<%==`, `link_to` with a user URL (`javascript:`), `redirect_to params[:url]` with `allow_other_host: true`.
11. Workers: arguments of a Sidekiq job are stored input. Does the job repeat the authorization, or trust an id that the user chose?

## Evidence to keep
- Ruby, Rails and Psych versions from `Gemfile.lock`.
- The callback chain for the affected action, inherited parts included.

## When to stop
- All controllers are compared with their route, and every by-name call has a known origin.
- Ask when behaviour depends on a private gem that is not in the supplied tree.

## Common mistakes
- Treating `where(name: params[:name])` as injectable; hash conditions bind.
- Forgetting concerns and initialisers that change a whole class at boot.
- Calling missing CSRF protection a bug on a token-authenticated API.
