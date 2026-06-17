# frozen_string_literal: true

require 'benchmark'
require 'pathname'

require 'active_support/core_ext/array/extract_options'
require 'active_support/core_ext/hash/deep_merge'
require 'active_support/core_ext/object/blank'
require 'active_support/core_ext/string/inflections'

module Rails
  def self.root
    '.'
  end

  def self.env
    'benchmark'
  end
end unless defined?(Rails)

require_relative '../lib/declarative_authorization/authorization'

class BenchmarkObject
  def initialize(attrs = {})
    @__attrs = attrs
    attrs.each do |key, _value|
      self.class.define_method(key) { @__attrs[key] } unless respond_to?(key)
    end
  end

  def inspect
    "#<#{self.class.name}>"
  end
end

class BenchmarkUser < BenchmarkObject
  def initialize(*roles)
    attrs = roles.last.is_a?(Hash) ? roles.pop : {}
    super({ role_symbols: roles }.merge(attrs))
  end
end

class BenchmarkRoleRecord < BenchmarkObject
  def self.name
    'Role'
  end
end

def generated_authorization_rules
  filler_rules = 120.times.map do |idx|
    "    role :filler_role_#{idx} do\n" \
      "      has_permission_on :reports, :to => :filler_privilege_#{idx}\n" \
      "    end"
  end.join("\n")

  <<-RULES
    privileges do
      privilege :manage, :items do
        includes :show, :edit, :update
      end
    end

    authorization do
#{filler_rules}

      role :primary_user do
        has_permission_on :reports, :to => :index

        has_permission_on :items, :to => :manage do
          if_attribute :organization => { :id => is { user.organization.id } }
        end

        has_permission_on :messages, :to => :edit do
          if_attribute :organization => { :id => is { user.organization.id } }
        end

        has_permission_on :messages, :to => :edit do
          if_attribute :owner_id => is { user.id }
        end

        has_permission_on :roles, :to => :show do
          if_attribute :name => ['manager', 'member']
        end

        has_permission_on :accounts, :to => :show do
          if_permitted_to :show, :roles
        end
      end

      role :limited_user do
        has_permission_on :orders, :to => :cancel, :join_by => :and do
          if_attribute :organization => { :id => is { user.organization.id } }
          if_attribute :status => is { 'issued' }
          if_attribute :deleted => is { false }
        end
      end
    end
  RULES
end

iterations = Integer(ENV.fetch('ITERATIONS', '20_000'))

reader = Authorization::Reader::DSLReader.new
reader.parse(generated_authorization_rules)
engine = Authorization::Engine.new(reader)

organization = BenchmarkObject.new(id: 10)
primary_user = BenchmarkUser.new(
  :primary_user,
  id: 7,
  organization: organization
)
limited_user = BenchmarkUser.new(
  :limited_user,
  id: 8,
  organization: organization
)

message = BenchmarkObject.new(organization: organization, owner_id: primary_user.id)
item = BenchmarkObject.new(organization: organization)
role_record = BenchmarkRoleRecord.new(name: 'manager')
account = BenchmarkObject.new(roles: [role_record])
order = BenchmarkObject.new(
  organization: organization,
  status: 'issued',
  deleted: false
)

checks = {
  'large context, no attributes' => [:index, { context: :reports, user: primary_user }],
  'hierarchical privilege, attributes' => [:manage, { context: :items, user: primary_user, object: item }],
  'multiple attribute alternatives' => [:edit, { context: :messages, user: primary_user, object: message }],
  'nested permission attribute' => [:show, { context: :accounts, user: primary_user, object: account }],
  'multi-attribute rule' => [:cancel, { context: :orders, user: limited_user, object: order }]
}

puts "Rules: #{reader.auth_rules_reader.auth_rules.length}"
puts "Contexts: #{reader.auth_rules_reader.auth_rules.flat_map { |rule| rule.contexts.to_a }.uniq.length}"
puts "Iterations per check: #{iterations}"
puts

def run_checks(engine, checks, iterations)
  checks.each do |label, (privilege, options)|
    engine.permit?(privilege, options)

    seconds = Benchmark.realtime do
      iterations.times do
        engine.permit?(privilege, options)
      end
    end

    calls_per_second = iterations / seconds
    puts format('%-34s %8.4fs  %10.1f calls/sec', label, seconds, calls_per_second)
  end
end

puts 'Uncached permit?'
run_checks(engine, checks, iterations)
puts

puts 'With request-local permission cache'
Authorization.with_permission_cache do
  run_checks(engine, checks, iterations)
end
