require 'test_helper'
require 'benchmark'

class AuthorizationPerformanceTest < Test::Unit::TestCase
  ITERATIONS = Integer(ENV.fetch('PERFORMANCE_ITERATIONS', '10_000'))

  def setup
    skip 'Set RUN_PERFORMANCE_TESTS=1 to run performance tests' unless ENV['RUN_PERFORMANCE_TESTS'] == '1'
  end

  def test_indexed_rule_matching_beats_context_scan
    context = :reports
    roles = [:target_role]
    privileges = [:target_privilege]
    rule_set = Authorization::AuthorizationRuleSet.new

    1_000.times do |idx|
      rule_set << Authorization::AuthorizationRule.new(:"role_#{idx}", [:"privilege_#{idx}"], context)
    end
    matching_rule = Authorization::AuthorizationRule.new(:target_role, [:target_privilege], context)
    rule_set << matching_rule

    rules = rule_set.to_a
    assert_equal [matching_rule], rule_set.matching(roles, privileges, context)

    optimized = measure { ITERATIONS.times { rule_set.matching(roles, privileges, context) } }
    context_scan = measure do
      ITERATIONS.times do
        rules.select { |rule| rule.matches?(roles, privileges, context) }
      end
    end

    assert_faster optimized, context_scan, factor: 4.0
  end

  def test_cached_rule_matching_beats_rebuilding_candidate_rules
    context = :reports
    roles = 25.times.collect { |idx| :"role_#{idx}" }
    privileges = 25.times.collect { |idx| :"privilege_#{idx}" }
    cached_rule_set = Authorization::AuthorizationRuleSet.new

    roles.each do |role|
      privileges.each do |privilege|
        cached_rule_set << Authorization::AuthorizationRule.new(role, [privilege], context)
      end
    end

    uncached_rule_set = UncachedMatchingRuleSet.new(cached_rule_set.to_a)
    assert_equal cached_rule_set.matching_rules(roles, privileges, context),
                 uncached_rule_set.matching_rules(roles, privileges, context)

    cached = measure { ITERATIONS.times { cached_rule_set.matching_rules(roles, privileges, context) } }
    uncached = measure { ITERATIONS.times { uncached_rule_set.matching_rules(roles, privileges, context) } }

    assert_faster cached, uncached, factor: 3.0
  end

  def test_unconditional_rule_fast_path_beats_attribute_validation
    attrs = {}
    conditions = 20.times.map do |idx|
      attr = :"attr_#{idx}"
      attrs[attr] = 1
      "            if_attribute :#{attr} => is { 50.times.inject(user.test_attr) { |sum, item| sum + item } - 1_225 }"
    end.join("\n")
    unconditional_engine = engine_for %(
      authorization do
        role :test_role do
          has_permission_on :permissions, :to => :test
        end
      end
    )
    conditional_engine = engine_for %(
      authorization do
        role :test_role do
          has_permission_on :permissions, :to => :test, :join_by => :and do
#{conditions}
          end
        end
      end
    )
    user = MockUser.new(:test_role, test_attr: 1)
    object = MockDataObject.new(attrs)

    assert unconditional_engine.permit?(:test, context: :permissions, user: user, object: object)
    assert conditional_engine.permit?(:test, context: :permissions, user: user, object: object)

    unconditional = measure do
      ITERATIONS.times do
        unconditional_engine.permit?(:test, context: :permissions, user: user, object: object)
      end
    end
    conditional = measure do
      ITERATIONS.times do
        conditional_engine.permit?(:test, context: :permissions, user: user, object: object)
      end
    end

    assert_faster unconditional, conditional, factor: 1.25
  end

  def test_value_block_cache_beats_repeated_evaluation
    value_block = proc do
      total = 0
      100.times { |idx| total += idx }
      user.test_attr + total - 4_950
    end
    conditions = {}
    attrs = {}
    20.times do |idx|
      attr = :"attr_#{idx}"
      conditions[attr] = [:is, value_block]
      attrs[attr] = 1
    end

    attribute = Authorization::Attribute.new(conditions)
    cached_validator = Authorization::Engine::AttributeValidator.new(
      nil,
      MockUser.new(:test_role, test_attr: 1),
      MockDataObject.new(attrs),
      :test,
      :permissions
    )
    uncached_validator = UncachedAttributeValidator.new(
      nil,
      MockUser.new(:test_role, test_attr: 1),
      MockDataObject.new(attrs),
      :test,
      :permissions
    )

    assert attribute.validate?(cached_validator)
    assert attribute.validate?(uncached_validator)

    cached = measure { ITERATIONS.times { attribute.validate?(cached_validator) } }
    uncached = measure { ITERATIONS.times { attribute.validate?(uncached_validator) } }

    assert_faster cached, uncached, factor: 2.0
  end

  def test_request_local_permission_cache_beats_repeated_conditional_permit
    attrs = {}
    conditions = 20.times.map do |idx|
      attr = :"attr_#{idx}"
      attrs[attr] = 1
      "            if_attribute :#{attr} => is { 100.times.inject(0) { |sum, item| sum + item } - 4_949 }"
    end.join("\n")
    engine = engine_for %(
      authorization do
        role :test_role do
          has_permission_on :permissions, :to => :test, :join_by => :and do
#{conditions}
          end
        end
      end
    )
    user = MockUser.new(:test_role)
    object = MockDataObject.new(attrs)

    assert engine.permit?(:test, context: :permissions, user: user, object: object)

    uncached = measure do
      ITERATIONS.times do
        engine.permit?(:test, context: :permissions, user: user, object: object)
      end
    end

    cached = nil
    Authorization.with_permission_cache do
      engine.permit?(:test, context: :permissions, user: user, object: object)
      cached = measure do
        ITERATIONS.times do
          engine.permit?(:test, context: :permissions, user: user, object: object)
        end
      end
    end

    assert_faster cached, uncached, factor: 2.0
  end

  private

  class UncachedMatchingRuleSet < Authorization::AuthorizationRuleSet
    def matching_rules(roles, privileges, context)
      @cached_matching_rules = {}
      super
    end
  end

  class UncachedAttributeValidator < Authorization::Engine::AttributeValidator
    def evaluate(value_block)
      instance_eval(&value_block)
    end
  end

  def engine_for(dsl)
    reader = Authorization::Reader::DSLReader.new
    reader.parse dsl
    Authorization::Engine.new(reader)
  end

  def measure(&block)
    GC.start
    Benchmark.realtime(&block)
  end

  def assert_faster(fast_time, slow_time, factor:)
    assert_operator fast_time, :<, slow_time / factor,
                    "Expected #{fast_time.round(6)}s to be at least #{factor}x faster than #{slow_time.round(6)}s"
  end
end
