require 'test_helper'

class AuthorizationTest < Test::Unit::TestCase
  def test_permit
    reader = Authorization::Reader::DSLReader.new
    reader.parse %(
      authorization do
        role :test_role do
          has_permission_on :permissions, :to => :test
        end
      end
    )
    engine = Authorization::Engine.new(reader)
    assert engine.permit?(:test, context: :permissions,
                                 user: MockUser.new(:test_role, :test_role_2))
    assert !engine.permit?(:test_2, context: :permissions_2,
                                    user: MockUser.new(:test_role))
    assert !engine.permit?(:test, context: :permissions,
                                  user: MockUser.new(:test_role_2))
  end

  def test_permit_context_people
    reader = Authorization::Reader::DSLReader.new
    reader.parse %(
      authorization do
        role :test_role do
          has_permission_on :people, :to => :test
        end
      end
    )
    engine = Authorization::Engine.new(reader)
    assert engine.permit?(:test, context: :people,
                                 user: MockUser.new(:test_role))
  end

  def test_permit_with_has_omnipotence
    reader = Authorization::Reader::DSLReader.new
    reader.parse %(
      authorization do
        role :admin do
          has_omnipotence
        end
      end
    )
    engine = Authorization::Engine.new(reader)
    assert engine.permit?(:test, context: :people,
                                 user: MockUser.new(:admin))
  end

  def test_permit_multiple_contexts
    reader = Authorization::Reader::DSLReader.new
    reader.parse %(
      authorization do
        role :test_role do
          has_permission_on [:permissions, :permissions_2], :to => :test
          has_permission_on :permissions_4, :permissions_5, :to => :test
        end
      end
    )
    engine = Authorization::Engine.new(reader)
    assert engine.permit?(:test, context: :permissions,
                                 user: MockUser.new(:test_role))
    assert engine.permit?(:test, context: :permissions_2,
                                 user: MockUser.new(:test_role))
    assert !engine.permit?(:test, context: :permissions_3,
                                  user: MockUser.new(:test_role))

    assert  engine.permit?(:test, context: :permissions_4, user: MockUser.new(:test_role))
    assert  engine.permit?(:test, context: :permissions_5, user: MockUser.new(:test_role))
  end

  def test_matching_auth_rules_preserves_definition_order
    reader = Authorization::Reader::DSLReader.new
    reader.parse %(
      authorization do
        role :test_role do
          has_permission_on :permissions, :to => :first
          has_permission_on :permissions, :to => :second
        end
      end
    )
    engine = Authorization::Engine.new(reader)

    rules = engine.auth_rules.matching([:test_role], [:second, :first], :permissions)

    assert_equal [[:first], [:second]], rules.collect { |rule| rule.privileges.to_a }
  end

  def test_matching_auth_rules_deduplicates_multi_privilege_rules
    reader = Authorization::Reader::DSLReader.new
    reader.parse %(
      authorization do
        role :test_role do
          has_permission_on :permissions, :to => [:first, :second]
        end
      end
    )
    engine = Authorization::Engine.new(reader)

    rules = engine.auth_rules.matching([:test_role], [:first, :second], :permissions)

    assert_equal 1, rules.length
  end

  def test_matching_auth_rules_rebuilds_index_after_mutation
    rule_set = Authorization::AuthorizationRuleSet.new
    rule = Authorization::AuthorizationRule.new(:test_role, [:read], :posts)

    rule_set << rule
    assert_equal [rule], rule_set.matching([:test_role], [:read], :posts)

    rule_set.delete(rule)
    assert_equal [], rule_set.matching([:test_role], [:read], :posts)
  end

  def test_matching_auth_rules_reuses_cached_internal_results
    rule_set = Authorization::AuthorizationRuleSet.new
    rule = Authorization::AuthorizationRule.new(:test_role, [:read], :posts)
    rule_set << rule

    first = rule_set.matching_rules([:test_role], [:read], :posts)
    second = rule_set.matching_rules([:test_role], [:read], :posts)

    assert_same first, second
    assert first.frozen?
  end

  def test_matching_auth_rules_public_result_mutation_does_not_corrupt_cache
    rule_set = Authorization::AuthorizationRuleSet.new
    rule = Authorization::AuthorizationRule.new(:test_role, [:read], :posts)
    rule_set << rule

    first = rule_set.matching([:test_role], [:read], :posts)
    first.clear

    assert_equal [rule], rule_set.matching([:test_role], [:read], :posts)
  end

  def test_authorization_rule_tracks_conditional_metadata
    rule = Authorization::AuthorizationRule.new(:test_role, [:read], :posts)

    assert rule.unconditional?
    assert !rule.conditional?

    rule.append_attribute Authorization::Attribute.new(id: [:is, 1])

    assert rule.conditional?
    assert !rule.unconditional?
  end

  def test_unconditional_rule_fast_path_preserves_rule_order_errors
    reader = Authorization::Reader::DSLReader.new
    reader.parse %(
      authorization do
        role :test_role do
          has_permission_on :permissions, :to => :test do
            if_attribute :missing_attr => is { 1 }
          end
          has_permission_on :permissions, :to => :test
        end
      end
    )
    engine = Authorization::Engine.new(reader)

    assert_raises Authorization::AuthorizationUsageError do
      engine.permit?(:test, context: :permissions,
                            user: MockUser.new(:test_role),
                            object: MockDataObject.new)
    end
  end

  def test_unconditional_rule_fast_path_skips_later_conditional_rules
    reader = Authorization::Reader::DSLReader.new
    reader.parse %(
      authorization do
        role :test_role do
          has_permission_on :permissions, :to => :test
          has_permission_on :permissions, :to => :test do
            if_attribute :missing_attr => is { 1 }
          end
        end
      end
    )
    engine = Authorization::Engine.new(reader)

    assert engine.permit?(:test, context: :permissions,
                                 user: MockUser.new(:test_role),
                                 object: MockDataObject.new)
  end

  def test_attribute_validator_caches_value_blocks_within_a_check
    evaluations = 0
    value_block = proc do
      evaluations += 1
      user.test_attr
    end
    attribute = Authorization::Attribute.new(
      first_attr: [:is, value_block],
      second_attr: [:is, value_block]
    )
    validator = Authorization::Engine::AttributeValidator.new(
      nil,
      MockUser.new(:test_role, test_attr: 1),
      MockDataObject.new(first_attr: 1, second_attr: 1),
      :test,
      :permissions
    )

    assert attribute.validate?(validator)
    assert_equal 1, evaluations
  end

  def test_permission_cache_is_disabled_by_default
    engine = engine_for_cache_tests
    user = MockUser.new(:test_role, test_attr: 1)
    object = MockDataObject.new(test_attr: 1)

    assert engine.permit?(:test, context: :permissions, user: user, object: object)
    object.instance_variable_set(:@test_attr, 2)

    assert !engine.permit?(:test, context: :permissions, user: user, object: object)
  end

  def test_permission_cache_can_be_cleared_after_mutation
    engine = engine_for_cache_tests
    user = MockUser.new(:test_role, test_attr: 1)
    object = MockDataObject.new(test_attr: 1)

    Authorization.with_permission_cache do
      assert engine.permit?(:test, context: :permissions, user: user, object: object)
      object.instance_variable_set(:@test_attr, 2)
      assert engine.permit?(:test, context: :permissions, user: user, object: object)

      Authorization.clear_permission_cache!

      assert !engine.permit?(:test, context: :permissions, user: user, object: object)
    end
  end

  def test_clear_cache_alias_clears_permission_cache
    engine = engine_for_cache_tests
    user = MockUser.new(:test_role, test_attr: 1)
    object = MockDataObject.new(test_attr: 1)

    Authorization.with_permission_cache do
      assert engine.permit?(:test, context: :permissions, user: user, object: object)
      object.instance_variable_set(:@test_attr, 2)

      Authorization.clear_cache!

      assert !engine.permit?(:test, context: :permissions, user: user, object: object)
    end
  end

  def test_permission_cache_is_cleared_after_block
    engine = engine_for_cache_tests
    user = MockUser.new(:test_role, test_attr: 1)
    object = MockDataObject.new(test_attr: 1)

    Authorization.with_permission_cache do
      assert engine.permit?(:test, context: :permissions, user: user, object: object)
      object.instance_variable_set(:@test_attr, 2)
      assert engine.permit?(:test, context: :permissions, user: user, object: object)
    end

    assert !engine.permit?(:test, context: :permissions, user: user, object: object)
  end

  def test_permission_cache_does_not_affect_permit_bang
    engine = engine_for_cache_tests
    user = MockUser.new(:test_role, test_attr: 1)
    object = MockDataObject.new(test_attr: 1)

    Authorization.with_permission_cache do
      assert engine.permit?(:test, context: :permissions, user: user, object: object)
      object.instance_variable_set(:@test_attr, 2)

      assert_raises Authorization::AttributeAuthorizationError do
        engine.permit!(:test, context: :permissions, user: user, object: object)
      end
    end
  end

  def test_permit_bang_false_returns_false_without_raising
    engine = engine_for_cache_tests

    assert_equal false,
                 engine.permit!(:missing, context: :permissions,
                                           user: MockUser.new(:test_role),
                                           bang: false)
  end

  def test_permit_predicate_does_not_raise_when_bang_true_is_passed
    engine = engine_for_cache_tests

    assert_equal false,
                 engine.permit?(:missing, context: :permissions,
                                           user: MockUser.new(:test_role),
                                           bang: true)
  end

  def test_permission_cache_key_includes_object_identity
    engine = engine_for_cache_tests
    user = MockUser.new(:test_role, test_attr: 1)
    allowed_object = MockDataObject.new(test_attr: 1)
    denied_object = MockDataObject.new(test_attr: 2)

    Authorization.with_permission_cache do
      assert engine.permit?(:test, context: :permissions, user: user, object: allowed_object)
      assert !engine.permit?(:test, context: :permissions, user: user, object: denied_object)
    end
  end

  def test_permission_cache_key_tracks_object_cache_version_changes
    engine = engine_for_cache_tests
    user = MockUser.new(:test_role, test_attr: 1)
    object = MockDataObject.new(id: 1, cache_version: 1, test_attr: 1)

    Authorization.with_permission_cache do
      assert engine.permit?(:test, context: :permissions, user: user, object: object)
      object.instance_variable_set(:@test_attr, 2)
      object.instance_variable_set(:@cache_version, 2)

      assert !engine.permit?(:test, context: :permissions, user: user, object: object)
    end
  end

  def test_permission_cache_key_tracks_object_updated_at_changes
    engine = engine_for_cache_tests
    user = MockUser.new(:test_role, test_attr: 1)
    object = MockDataObject.new(id: 1, updated_at: Time.at(1), test_attr: 1)

    Authorization.with_permission_cache do
      assert engine.permit?(:test, context: :permissions, user: user, object: object)
      object.instance_variable_set(:@test_attr, 2)
      object.instance_variable_set(:@updated_at, Time.at(2))

      assert !engine.permit?(:test, context: :permissions, user: user, object: object)
    end
  end

  def test_permission_cache_key_tracks_user_cache_version_changes
    engine = engine_for_cache_tests
    user = MockUser.new(:test_role, id: 1, cache_version: 1, test_attr: 1)
    object = MockDataObject.new(test_attr: 1)

    Authorization.with_permission_cache do
      assert engine.permit?(:test, context: :permissions, user: user, object: object)
      user.instance_variable_set(:@test_attr, 2)
      user.instance_variable_set(:@cache_version, 2)

      assert !engine.permit?(:test, context: :permissions, user: user, object: object)
    end
  end

  def test_permission_cache_key_includes_skip_attribute_test
    engine = engine_for_cache_tests
    user = MockUser.new(:test_role, test_attr: 1)
    object = MockDataObject.new(test_attr: 2)

    Authorization.with_permission_cache do
      assert engine.permit?(:test, context: :permissions, user: user,
                                   object: object, skip_attribute_test: true)
      assert !engine.permit?(:test, context: :permissions, user: user,
                                    object: object)
    end
  end

  def test_permission_cache_key_includes_engine_identity
    allowed_reader = Authorization::Reader::DSLReader.new
    allowed_reader.parse %(
      authorization do
        role :test_role do
          has_permission_on :permissions, :to => :test
        end
      end
    )
    denied_reader = Authorization::Reader::DSLReader.new
    denied_reader.parse %(authorization do; end)
    allowed_engine = Authorization::Engine.new(allowed_reader)
    denied_engine = Authorization::Engine.new(denied_reader)
    user = MockUser.new(:test_role)

    Authorization.with_permission_cache do
      assert allowed_engine.permit?(:test, context: :permissions, user: user)
      assert !denied_engine.permit?(:test, context: :permissions, user: user)
    end
  end

  def test_permission_cache_key_includes_user_roles
    reader = Authorization::Reader::DSLReader.new
    reader.parse %(
      authorization do
        role :test_role do
          has_permission_on :permissions, :to => :test
        end
      end
    )
    engine = Authorization::Engine.new(reader)
    user = MockUser.new

    Authorization.with_permission_cache do
      assert !engine.permit?(:test, context: :permissions, user: user)
      user.role_symbols << :test_role
      assert engine.permit?(:test, context: :permissions, user: user)
    end
  end

  def test_permission_cache_key_tracks_current_user_changes
    reader = Authorization::Reader::DSLReader.new
    reader.parse %(
      authorization do
        role :test_role do
          has_permission_on :permissions, :to => :test
        end
      end
    )
    engine = Authorization::Engine.new(reader)

    Authorization.with_permission_cache do
      Authorization.current_user = MockUser.new(:test_role)
      assert engine.permit?(:test, context: :permissions)

      Authorization.current_user = MockUser.new(:other_role)
      assert !engine.permit?(:test, context: :permissions)
    end
  ensure
    Authorization.current_user = nil
  end

  def test_permission_cache_does_not_store_ignore_access_control_results
    engine = engine_for_cache_tests
    user = MockUser.new(:test_role, test_attr: 1)
    object = MockDataObject.new(test_attr: 2)

    Authorization.with_permission_cache do
      assert !engine.permit?(:test, context: :permissions, user: user, object: object)

      Authorization.ignore_access_control(true)
      assert engine.permit?(:test, context: :permissions, user: user, object: object)

      Authorization.ignore_access_control(false)
      assert !engine.permit?(:test, context: :permissions, user: user, object: object)
    end
  ensure
    Authorization.ignore_access_control(false)
  end

  def test_permission_cache_is_restored_after_exception
    assert_raises RuntimeError do
      Authorization.with_permission_cache do
        assert Authorization.permission_cache_enabled?
        raise 'cache block failed'
      end
    end

    assert !Authorization.permission_cache_enabled?
    assert_nil Authorization.permission_cache
  end

  def test_permission_cache_does_not_leak_across_threads
    engine = engine_for_cache_tests
    user = MockUser.new(:test_role, test_attr: 1)
    object = MockDataObject.new(test_attr: 1)

    Authorization.with_permission_cache do
      assert engine.permit?(:test, context: :permissions, user: user, object: object)
      object.instance_variable_set(:@test_attr, 2)

      other_thread_result = Thread.new do
        Authorization.with_permission_cache do
          engine.permit?(:test, context: :permissions, user: user, object: object)
        end
      end.value

      assert !other_thread_result
      assert engine.permit?(:test, context: :permissions, user: user, object: object)
    end
  end

  def test_nested_permission_cache_blocks_share_clear_state
    engine = engine_for_cache_tests
    user = MockUser.new(:test_role, test_attr: 1)
    object = MockDataObject.new(test_attr: 1)

    Authorization.with_permission_cache do
      assert engine.permit?(:test, context: :permissions, user: user, object: object)
      object.instance_variable_set(:@test_attr, 2)
      assert engine.permit?(:test, context: :permissions, user: user, object: object)

      Authorization.with_permission_cache do
        Authorization.clear_permission_cache!
        assert !engine.permit?(:test, context: :permissions, user: user, object: object)
      end

      assert !engine.permit?(:test, context: :permissions, user: user, object: object)
    end
  end

  def test_permit_with_frozen_roles
    reader = Authorization::Reader::DSLReader.new
    reader.parse %(
      authorization do
        role :other_role do
          includes :test_role
        end
        role :test_role do
          has_permission_on :permissions, :to => :test
        end
      end
    )
    engine = Authorization::Engine.new(reader)
    roles = [:other_role].freeze
    assert engine.permit?(:test, context: :permissions,
                                 user: MockUser.new(role_symbols: roles))
  end

  def test_roles_with_hierarchy_returns_copy_of_cached_roles
    reader = Authorization::Reader::DSLReader.new
    reader.parse %(
      authorization do
        role :other_role do
          includes :test_role
        end
        role :test_role do
          has_permission_on :permissions, :to => :test
        end
      end
    )
    engine = Authorization::Engine.new(reader)
    user = MockUser.new(:other_role)

    roles = engine.roles_with_hierarchy_for(user)
    roles.clear

    assert_equal [:other_role, :test_role], engine.roles_with_hierarchy_for(user)
  end

  def test_obligations_without_conditions
    reader = Authorization::Reader::DSLReader.new
    reader.parse %(
      authorization do
        role :test_role do
          has_permission_on :permissions, :to => :test
        end
      end
    )
    engine = Authorization::Engine.new(reader)
    assert_equal [{}], engine.obligations(:test, context: :permissions,
                                                 user: MockUser.new(:test_role))
  end

  def test_obligations_with_conditions
    reader = Authorization::Reader::DSLReader.new
    reader.parse %(
      authorization do
        role :test_role do
          has_permission_on :permissions, :to => :test do
            if_attribute :attr => is { user.attr }
          end
        end
      end
    )
    engine = Authorization::Engine.new(reader)
    assert_equal [{ attr: [:is, 1] }],
                 engine.obligations(:test, context: :permissions,
                                           user: MockUser.new(:test_role, attr: 1))
  end

  def test_obligations_with_omnipotence
    reader = Authorization::Reader::DSLReader.new
    reader.parse %(
      authorization do
        role :admin do
          has_omnipotence
        end
        role :test_role do
          has_permission_on :permissions, :to => :test do
            if_attribute :attr => is { user.attr }
          end
        end
      end
    )
    engine = Authorization::Engine.new(reader)
    assert_equal [],
                 engine.obligations(:test, context: :permissions,
                                           user: MockUser.new(:test_role, :admin, attr: 1))
  end

  def test_obligations_with_anded_conditions
    reader = Authorization::Reader::DSLReader.new
    reader.parse %(
      authorization do
        role :test_role do
          has_permission_on :permissions, :to => :test, :join_by => :and do
            if_attribute :attr => is { user.attr }
            if_attribute :attr_2 => is { user.attr_2 }
          end
        end
      end
    )
    engine = Authorization::Engine.new(reader)
    assert_equal [{ attr: [:is, 1], attr_2: [:is, 2] }],
                 engine.obligations(:test, context: :permissions,
                                           user: MockUser.new(:test_role, attr: 1, attr_2: 2))
  end

  def test_obligations_with_deep_anded_conditions
    reader = Authorization::Reader::DSLReader.new
    reader.parse %(
      authorization do
        role :test_role do
          has_permission_on :permissions, :to => :test, :join_by => :and do
            if_attribute :attr => { :deeper_attr => is { user.deeper_attr }}
            if_attribute :attr => { :deeper_attr_2 => is { user.deeper_attr_2 }}
          end
        end
      end
    )
    engine = Authorization::Engine.new(reader)
    assert_equal [{ attr: { deeper_attr: [:is, 1], deeper_attr_2: [:is, 2] } }],
                 engine.obligations(:test, context: :permissions,
                                           user: MockUser.new(:test_role, deeper_attr: 1, deeper_attr_2: 2))
  end

  def test_obligations_with_has_many
    reader = Authorization::Reader::DSLReader.new
    reader.parse %(
      authorization do
        role :test_role do
          has_permission_on :permissions, :to => :test do
            if_attribute :attrs => { :deeper_attr => is { user.deeper_attr } }
          end
        end
      end
    )
    engine = Authorization::Engine.new(reader)
    assert_equal [{ attrs: { deeper_attr: [:is, 1] } }],
                 engine.obligations(:test, context: :permissions,
                                           user: MockUser.new(:test_role, deeper_attr: 1))
  end

  def test_obligations_with_conditions_and_empty
    reader = Authorization::Reader::DSLReader.new
    reader.parse %(
      authorization do
        role :test_role do
          has_permission_on :permissions, :to => :test
          has_permission_on :permissions, :to => :test do
            if_attribute :attr => is { user.attr }
          end
        end
      end
    )
    engine = Authorization::Engine.new(reader)
    assert_equal [{}, { attr: [:is, 1] }],
                 engine.obligations(:test, context: :permissions,
                                           user: MockUser.new(:test_role, attr: 1))
  end

  def test_obligations_with_permissions
    reader = Authorization::Reader::DSLReader.new
    reader.parse %(
      authorization do
        role :test_role do
          has_permission_on :permissions, :to => :test do
            if_attribute :attr => is { user.attr }
          end
          has_permission_on :permission_children, :to => :test do
            if_permitted_to :test, :permission, :context => :permissions
          end
          has_permission_on :permission_children_2, :to => :test do
            if_permitted_to :test, :permission
          end
          has_permission_on :permission_children_children, :to => :test do
            if_permitted_to :test, :permission_child => :permission,
                            :context => :permissions
          end
        end
      end
    )
    engine = Authorization::Engine.new(reader)
    assert_equal [{ permission: { attr: [:is, 1] } }],
                 engine.obligations(:test, context: :permission_children,
                                           user: MockUser.new(:test_role, attr: 1))
    assert_equal [{ permission: { attr: [:is, 1] } }],
                 engine.obligations(:test, context: :permission_children_2,
                                           user: MockUser.new(:test_role, attr: 1))
    assert_equal [{ permission_child: { permission: { attr: [:is, 1] } } }],
                 engine.obligations(:test, context: :permission_children_children,
                                           user: MockUser.new(:test_role, attr: 1))
  end

  def test_obligations_with_has_many_permissions
    reader = Authorization::Reader::DSLReader.new
    reader.parse %(
      authorization do
        role :test_role do
          has_permission_on :permissions, :to => :test do
            if_attribute :attr => is { user.attr }
          end
          has_permission_on :permission_children, :to => :test do
            if_permitted_to :test, :permissions, :context => :permissions
          end
          has_permission_on :permission_children_2, :to => :test do
            if_permitted_to :test, :permissions
          end
          has_permission_on :permission_children_children, :to => :test do
            if_permitted_to :test, :permission_child => :permissions,
                            :context => :permissions
          end
        end
      end
    )
    engine = Authorization::Engine.new(reader)
    assert_equal [{ permissions: { attr: [:is, 1] } }],
                 engine.obligations(:test, context: :permission_children,
                                           user: MockUser.new(:test_role, attr: 1))
    assert_equal [{ permissions: { attr: [:is, 1] } }],
                 engine.obligations(:test, context: :permission_children_2,
                                           user: MockUser.new(:test_role, attr: 1))
    assert_equal [{ permission_child: { permissions: { attr: [:is, 1] } } }],
                 engine.obligations(:test, context: :permission_children_children,
                                           user: MockUser.new(:test_role, attr: 1))
  end

  def test_obligations_with_permissions_multiple
    reader = Authorization::Reader::DSLReader.new
    reader.parse %(
      authorization do
        role :test_role do
          has_permission_on :permissions, :to => :test do
            if_attribute :attr => is { 1 }
            if_attribute :attr => is { 2 }
          end
          has_permission_on :permission_children_children, :to => :test do
            if_permitted_to :test, :permission_child => :permission
          end
        end
      end
    )
    engine = Authorization::Engine.new(reader)
    assert_equal [{ permission_child: { permission: { attr: [:is, 1] } } },
                  { permission_child: { permission: { attr: [:is, 2] } } }],
                 engine.obligations(:test, context: :permission_children_children,
                                           user: MockUser.new(:test_role))
  end

  def test_obligations_with_permissions_and_anded_conditions
    reader = Authorization::Reader::DSLReader.new
    reader.parse %(
      authorization do
        role :test_role do
          has_permission_on :permission_children, :to => :test, :join_by => :and do
            if_permitted_to :test, :permission
            if_attribute :test_attr => 1
          end
          has_permission_on :permissions, :to => :test do
            if_attribute :test_attr => 1
          end
        end
      end
    )
    engine = Authorization::Engine.new(reader)

    assert_equal [{ test_attr: [:is, 1], permission: { test_attr: [:is, 1] } }],
                 engine.obligations(:test, context: :permission_children,
                                           user: MockUser.new(:test_role))
  end

  def test_guest_user
    reader = Authorization::Reader::DSLReader.new
    reader.parse %(
      authorization do
        role :guest do
          has_permission_on :permissions, :to => :test
        end
      end
    )
    engine = Authorization::Engine.new(reader)
    # test intermittently fails
    assert engine.permit?(:test, context: :permissions)
    assert !engine.permit?(:test, context: :permissions_2)
  end

  def test_default_role
    previous_default_role = Authorization.default_role
    Authorization.default_role = :anonymous
    reader = Authorization::Reader::DSLReader.new
    reader.parse %(
      authorization do
        role :anonymous do
          has_permission_on :permissions, :to => :test
        end
      end
    )
    engine = Authorization::Engine.new(reader)
    # test intermittently fails
    assert engine.permit?(:test, context: :permissions)
    assert !engine.permit?(:test, context: :permissions,
                                  user: MockUser.new(:guest))
    # reset the default role, so that it does not mess up other tests
    Authorization.default_role = previous_default_role
  end

  def test_invalid_user_model
    reader = Authorization::Reader::DSLReader.new
    reader.parse %(
      authorization do
        role :guest do
          has_permission_on :permissions, :to => :test
        end
      end
    )
    engine = Authorization::Engine.new(reader)
    assert_raises(Authorization::AuthorizationUsageError) do
      engine.permit?(:test, context: :permissions, user: MockUser.new(1, 2))
    end
    assert_raises(Authorization::AuthorizationUsageError) do
      engine.permit?(:test, context: :permissions, user: MockDataObject.new)
    end
  end

  def test_role_hierarchy
    reader = Authorization::Reader::DSLReader.new
    reader.parse %(
      authorization do
        role :test_role do
          includes :lower_role
          has_permission_on :permissions, :to => :test
        end
        role :lower_role do
          has_permission_on :permissions, :to => :lower
        end
      end
    )
    engine = Authorization::Engine.new(reader)
    assert engine.permit?(:lower, context: :permissions,
                                  user: MockUser.new(:test_role))
  end

  def test_role_hierarchy_infinity
    reader = Authorization::Reader::DSLReader.new
    reader.parse %(
      authorization do
        role :test_role do
          includes :lower_role
          has_permission_on :permissions, :to => :test
        end
        role :lower_role do
          includes :higher_role
          has_permission_on :permissions, :to => :lower
        end
      end
    )
    engine = Authorization::Engine.new(reader)
    assert engine.permit?(:lower, context: :permissions,
                                  user: MockUser.new(:test_role))
  end

  def test_privilege_hierarchy
    reader = Authorization::Reader::DSLReader.new
    reader.parse %(
      privileges do
        privilege :test, :permissions do
          includes :lower
        end
      end
      authorization do
        role :test_role do
          has_permission_on :permissions, :to => :test
        end
      end
    )
    engine = Authorization::Engine.new(reader)
    assert engine.permit?(:lower, context: :permissions,
                                  user: MockUser.new(:test_role))
  end

  def test_privilege_hierarchy_without_context
    reader = Authorization::Reader::DSLReader.new
    reader.parse %(
      privileges do
        privilege :read do
          includes :list, :show
        end
      end
      authorization do
        role :test_role do
          has_permission_on :permissions, :to => :read
        end
      end
    )
    engine = Authorization::Engine.new(reader)
    assert engine.permit?(:list, context: :permissions,
                                 user: MockUser.new(:test_role))
  end

  def test_attribute_is
    reader = Authorization::Reader::DSLReader.new
    reader.parse %(
      authorization do
        role :test_role do
          has_permission_on :permissions, :to => :test do
            if_attribute :test_attr => is { user.test_attr }
            if_attribute :test_attr => 3
          end
        end
      end
    )
    engine = Authorization::Engine.new(reader)
    assert engine.permit?(:test, context: :permissions,
                                 user: MockUser.new(:test_role, test_attr: 1),
                                 object: MockDataObject.new(test_attr: 1))
    assert engine.permit?(:test, context: :permissions,
                                 user: MockUser.new(:test_role, test_attr: 2),
                                 object: MockDataObject.new(test_attr: 3))
    assert(!engine.permit?(:test, context: :permissions,
                                  user: MockUser.new(:test_role, test_attr: 2),
                                  object: MockDataObject.new(test_attr: 1)))
  end

  def test_attribute_is_not
    reader = Authorization::Reader::DSLReader.new
    reader.parse %(
      authorization do
        role :test_role do
          has_permission_on :permissions, :to => :test do
            if_attribute :test_attr => is_not { user.test_attr }
          end
        end
      end
    )
    engine = Authorization::Engine.new(reader)
    assert !engine.permit?(:test, context: :permissions,
                                  user: MockUser.new(:test_role, test_attr: 1),
                                  object: MockDataObject.new(test_attr: 1))
    assert engine.permit?(:test, context: :permissions,
                                 user: MockUser.new(:test_role, test_attr: 2),
                                 object: MockDataObject.new(test_attr: 1))
  end

  def test_attribute_contains
    reader = Authorization::Reader::DSLReader.new
    reader.parse %(
      authorization do
        role :test_role do
          has_permission_on :permissions, :to => :test do
            if_attribute :test_attr => contains { user.test_attr }
          end
        end
      end
    )
    engine = Authorization::Engine.new(reader)
    assert engine.permit?(:test, context: :permissions,
                                 user: MockUser.new(:test_role, test_attr: 1),
                                 object: MockDataObject.new(test_attr: [1, 2]))
    assert !engine.permit?(:test, context: :permissions,
                                  user: MockUser.new(:test_role, test_attr: 3),
                                  object: MockDataObject.new(test_attr: [1, 2]))
  end

  def test_attribute_does_not_contain
    reader = Authorization::Reader::DSLReader.new
    reader.parse %(
      authorization do
        role :test_role do
          has_permission_on :permissions, :to => :test do
            if_attribute :test_attr => does_not_contain { user.test_attr }
          end
        end
      end
    )
    engine = Authorization::Engine.new(reader)
    assert !engine.permit?(:test, context: :permissions,
                                  user: MockUser.new(:test_role, test_attr: 1),
                                  object: MockDataObject.new(test_attr: [1, 2]))
    assert engine.permit?(:test, context: :permissions,
                                 user: MockUser.new(:test_role, test_attr: 3),
                                 object: MockDataObject.new(test_attr: [1, 2]))
  end

  def test_attribute_in_array
    reader = Authorization::Reader::DSLReader.new
    reader.parse %(
      authorization do
        role :test_role do
          has_permission_on :permissions, :to => :test do
            if_attribute :test_attr => is_in { [1,2] }
            if_attribute :test_attr => [2,3]
          end
        end
      end
    )
    engine = Authorization::Engine.new(reader)
    assert engine.permit?(:test, context: :permissions,
                                 user: MockUser.new(:test_role),
                                 object: MockDataObject.new(test_attr: 1))
    assert engine.permit?(:test, context: :permissions,
                                 user: MockUser.new(:test_role),
                                 object: MockDataObject.new(test_attr: 3))
    assert !engine.permit?(:test, context: :permissions,
                                  user: MockUser.new(:test_role),
                                  object: MockDataObject.new(test_attr: 4))
  end

  def test_attribute_not_in_array
    reader = Authorization::Reader::DSLReader.new
    reader.parse %(
      authorization do
        role :test_role do
          has_permission_on :permissions, :to => :test do
            if_attribute :test_attr => is_not_in { [1,2] }
          end
        end
      end
    )
    engine = Authorization::Engine.new(reader)
    assert !engine.permit?(:test, context: :permissions,
                                  user: MockUser.new(:test_role),
                                  object: MockDataObject.new(test_attr: 1))
    assert engine.permit?(:test, context: :permissions,
                                 user: MockUser.new(:test_role),
                                 object: MockDataObject.new(test_attr: 4))
  end

  def test_attribute_intersects_with
    reader = Authorization::Reader::DSLReader.new
    reader.parse %(
      authorization do
        role :test_role do
          has_permission_on :permissions, :to => :test do
            if_attribute :test_attrs => intersects_with { [1,2] }
          end
        end
        role :test_role_2 do
          has_permission_on :permissions, :to => :test do
            if_attribute :test_attrs => intersects_with { 1 }
          end
        end
      end
    )

    engine = Authorization::Engine.new(reader)
    assert_raises Authorization::AuthorizationUsageError do
      engine.permit?(:test, context: :permissions,
                            user: MockUser.new(:test_role),
                            object: MockDataObject.new(test_attrs: 1))
    end
    assert_raises Authorization::AuthorizationUsageError do
      engine.permit?(:test, context: :permissions,
                            user: MockUser.new(:test_role_2),
                            object: MockDataObject.new(test_attrs: [1, 2]))
    end
    assert engine.permit?(:test, context: :permissions,
                                 user: MockUser.new(:test_role),
                                 object: MockDataObject.new(test_attrs: [1, 3]))
    assert !engine.permit?(:test, context: :permissions,
                                  user: MockUser.new(:test_role),
                                  object: MockDataObject.new(test_attrs: [3, 4]))
  end

  def test_attribute_lte
    reader = Authorization::Reader::DSLReader.new
    reader.parse %(
      authorization do
        role :test_role do
          has_permission_on :permissions, :to => :test do
            if_attribute :test_attr => lte { user.test_attr }
            if_attribute :test_attr => 3
          end
        end
      end
    )
    engine = Authorization::Engine.new(reader)
    # object < user -> pass
    assert engine.permit?(:test, context: :permissions,
                                 user: MockUser.new(:test_role, test_attr: 2),
                                 object: MockDataObject.new(test_attr: 1))
    # object > user && object = control -> pass
    assert engine.permit?(:test, context: :permissions,
                                 user: MockUser.new(:test_role, test_attr: 2),
                                 object: MockDataObject.new(test_attr: 3))
    # object = user -> pass
    assert engine.permit?(:test, context: :permissions,
                                 user: MockUser.new(:test_role, test_attr: 1),
                                 object: MockDataObject.new(test_attr: 1))
    # object > user -> fail
    assert(!engine.permit?(:test, context: :permissions,
                                  user: MockUser.new(:test_role, test_attr: 1),
                                  object: MockDataObject.new(test_attr: 2)))
  end

  def test_attribute_gt
    reader = Authorization::Reader::DSLReader.new
    reader.parse %(
      authorization do
        role :test_role do
          has_permission_on :permissions, :to => :test do
            if_attribute :test_attr => gt { user.test_attr }
            if_attribute :test_attr => 3
          end
        end
      end
    )
    engine = Authorization::Engine.new(reader)
    # object > user -> pass
    assert engine.permit?(:test, context: :permissions,
                                 user: MockUser.new(:test_role, test_attr: 1),
                                 object: MockDataObject.new(test_attr: 2))
    # object < user && object = control -> pass
    assert engine.permit?(:test, context: :permissions,
                                 user: MockUser.new(:test_role, test_attr: 4),
                                 object: MockDataObject.new(test_attr: 3))
    # object = user -> fail
    assert(!engine.permit?(:test, context: :permissions,
                                  user: MockUser.new(:test_role, test_attr: 1),
                                  object: MockDataObject.new(test_attr: 1)))
    # object < user -> fail
    assert(!engine.permit?(:test, context: :permissions,
                                  user: MockUser.new(:test_role, test_attr: 2),
                                  object: MockDataObject.new(test_attr: 1)))
  end

  def test_attribute_gte
    reader = Authorization::Reader::DSLReader.new
    reader.parse %(
      authorization do
        role :test_role do
          has_permission_on :permissions, :to => :test do
            if_attribute :test_attr => gte { user.test_attr }
            if_attribute :test_attr => 3
          end
        end
      end
    )
    engine = Authorization::Engine.new(reader)
    # object > user -> pass
    assert engine.permit?(:test, context: :permissions,
                                 user: MockUser.new(:test_role, test_attr: 1),
                                 object: MockDataObject.new(test_attr: 2))
    # object < user && object = control -> pass
    assert engine.permit?(:test, context: :permissions,
                                 user: MockUser.new(:test_role, test_attr: 4),
                                 object: MockDataObject.new(test_attr: 3))
    # object = user -> pass
    assert engine.permit?(:test, context: :permissions,
                                 user: MockUser.new(:test_role, test_attr: 1),
                                 object: MockDataObject.new(test_attr: 1))
    # object < user -> fail
    assert(!engine.permit?(:test, context: :permissions,
                                  user: MockUser.new(:test_role, test_attr: 2),
                                  object: MockDataObject.new(test_attr: 1)))
  end

  def test_attribute_deep
    reader = Authorization::Reader::DSLReader.new
    reader.parse %(
      authorization do
        role :test_role do
          has_permission_on :permissions, :to => :test do
            if_attribute :test_attr_1 => {:test_attr_2 => contains { 1 }}
          end
        end
      end
    )
    engine = Authorization::Engine.new(reader)
    assert engine.permit?(:test, context: :permissions,
                                 user: MockUser.new(:test_role),
                                 object: MockDataObject.new(test_attr_1: MockDataObject.new(test_attr_2: [1, 2])))
    assert !engine.permit?(:test, context: :permissions,
                                  user: MockUser.new(:test_role),
                                  object: MockDataObject.new(test_attr_1: MockDataObject.new(test_attr_2: [3, 4])))
    assert_equal [{ test_attr_1: { test_attr_2: [:contains, 1] } }],
                 engine.obligations(:test, context: :permissions,
                                           user: MockUser.new(:test_role))
  end

  def test_attribute_has_many
    reader = Authorization::Reader::DSLReader.new
    reader.parse %(
      authorization do
        role :test_role do
          has_permission_on :companies, :to => :read do
            if_attribute :branches => {:city => is { user.city } }
          end
        end
      end
    )
    engine = Authorization::Engine.new(reader)

    company = MockDataObject.new(branches: [
                                   MockDataObject.new(city: 'Barcelona'),
                                   MockDataObject.new(city: 'Paris')
                                 ])
    assert engine.permit!(:read, context: :companies,
                                 user: MockUser.new(:test_role, city: 'Paris'),
                                 object: company)
    assert !engine.permit?(:read, context: :companies,
                                  user: MockUser.new(:test_role, city: 'London'),
                                  object: company)
  end

  def test_attribute_non_block
    reader = Authorization::Reader::DSLReader.new
    reader.parse %(
      authorization do
        role :test_role do
          has_permission_on :permissions, :to => :test do
            if_attribute :test_attr => 1
          end
        end
      end
    )
    engine = Authorization::Engine.new(reader)
    assert engine.permit?(:test, context: :permissions,
                                 user: MockUser.new(:test_role),
                                 object: MockDataObject.new(test_attr: 1))
    assert !engine.permit?(:test, context: :permissions,
                                  user: MockUser.new(:test_role),
                                  object: MockDataObject.new(test_attr: 2))
  end

  def test_attribute_multiple
    reader = Authorization::Reader::DSLReader.new
    reader.parse %(
      authorization do
        role :test_role do
          has_permission_on :permissions, :to => :test do
            if_attribute :test_attr => 1
            if_attribute :test_attr => 2  # or
          end
        end
      end
    )
    engine = Authorization::Engine.new(reader)
    assert engine.permit?(:test, context: :permissions,
                                 user: MockUser.new(:test_role),
                                 object: MockDataObject.new(test_attr: 1))
    assert engine.permit?(:test, context: :permissions,
                                 user: MockUser.new(:test_role),
                                 object: MockDataObject.new(test_attr: 2))
  end

  class PermissionMock < MockDataObject
    def self.name
      'Permission'
    end
  end

  class CountingPermissionMock < PermissionMock
    class << self
      attr_accessor :test_attr_reads
    end
    self.test_attr_reads = 0

    def test_attr
      self.class.test_attr_reads += 1
      @test_attr
    end
  end

  def test_attribute_with_permissions
    reader = Authorization::Reader::DSLReader.new
    reader.parse %(
      authorization do
        role :test_role do
          has_permission_on :permissions, :to => :test do
            if_attribute :test_attr => 1
          end
          has_permission_on :permission_children, :to => :test do
            if_permitted_to :test, :permission
          end
        end
      end
    )
    engine = Authorization::Engine.new(reader)

    perm_data_attr_1 = PermissionMock.new(test_attr: 1)
    perm_data_attr_2 = PermissionMock.new(test_attr: 2)
    assert engine.permit?(:test, context: :permission_children,
                                 user: MockUser.new(:test_role),
                                 object: MockDataObject.new(permission: perm_data_attr_1))
    assert !engine.permit?(:test, context: :permission_children,
                                  user: MockUser.new(:test_role),
                                  object: MockDataObject.new(permission: perm_data_attr_2))
  end

  def test_attribute_with_permission_reuses_nested_check_within_validator
    reader = Authorization::Reader::DSLReader.new
    reader.parse %(
      authorization do
        role :test_role do
          has_permission_on :permissions, :to => :test do
            if_attribute :test_attr => 1
          end
          has_permission_on :permission_children, :to => :test, :join_by => :and do
            if_permitted_to :test, :permission
            if_permitted_to :test, :permission
          end
        end
      end
    )
    engine = Authorization::Engine.new(reader)
    permission = CountingPermissionMock.new(test_attr: 1)
    CountingPermissionMock.test_attr_reads = 0

    assert engine.permit?(:test, context: :permission_children,
                                 user: MockUser.new(:test_role),
                                 object: MockDataObject.new(permission: permission))
    assert_equal 1, CountingPermissionMock.test_attr_reads
  end

  def test_attribute_with_permission_reuses_denied_nested_check_within_validator
    reader = Authorization::Reader::DSLReader.new
    reader.parse %(
      authorization do
        role :test_role do
          has_permission_on :permissions, :to => :test do
            if_attribute :test_attr => 1
          end
          has_permission_on :permission_children, :to => :test, :join_by => :or do
            if_permitted_to :test, :permission
            if_permitted_to :test, :permission
          end
        end
      end
    )
    engine = Authorization::Engine.new(reader)
    permission = CountingPermissionMock.new(test_attr: 2)
    CountingPermissionMock.test_attr_reads = 0

    assert !engine.permit?(:test, context: :permission_children,
                                  user: MockUser.new(:test_role),
                                  object: MockDataObject.new(permission: permission))
    assert_equal 1, CountingPermissionMock.test_attr_reads
  end

  def test_attribute_with_has_many_permissions
    reader = Authorization::Reader::DSLReader.new
    reader.parse %(
      authorization do
        role :test_role do
          has_permission_on :permissions, :to => :test do
            if_attribute :test_attr => 1
          end
          has_permission_on :permission_children, :to => :test do
            if_permitted_to :test, :permissions
          end
        end
      end
    )
    engine = Authorization::Engine.new(reader)

    perm_data_attr_1 = PermissionMock.new(test_attr: 1)
    perm_data_attr_2 = PermissionMock.new(test_attr: 2)
    assert engine.permit?(:test, context: :permission_children,
                                 user: MockUser.new(:test_role),
                                 object: MockDataObject.new(permissions: [perm_data_attr_1]))
    assert !engine.permit?(:test, context: :permission_children,
                                  user: MockUser.new(:test_role),
                                  object: MockDataObject.new(permissions: [perm_data_attr_2]))
  end

  def test_attribute_with_deep_permissions
    reader = Authorization::Reader::DSLReader.new
    reader.parse %(
      authorization do
        role :test_role do
          has_permission_on :permissions, :to => :test do
            if_attribute :test_attr => 1
          end
          has_permission_on :permission_children, :to => :test do
            if_permitted_to :test, :shallow_permission => :permission
          end
        end
      end
    )
    engine = Authorization::Engine.new(reader)

    perm_data_attr_1 = PermissionMock.new(test_attr: 1)
    perm_data_attr_2 = PermissionMock.new(test_attr: 2)
    assert engine.permit?(:test, context: :permission_children,
                                 user: MockUser.new(:test_role),
                                 object: MockDataObject.new(shallow_permission: MockDataObject.new(permission: perm_data_attr_1)))
    assert !engine.permit?(:test, context: :permission_children,
                                  user: MockUser.new(:test_role),
                                  object: MockDataObject.new(shallow_permission: MockDataObject.new(permission: perm_data_attr_2)))
  end

  def test_attribute_with_deep_has_many_permissions
    reader = Authorization::Reader::DSLReader.new
    reader.parse %(
      authorization do
        role :test_role do
          has_permission_on :permissions, :to => :test do
            if_attribute :test_attr => 1
          end
          has_permission_on :permission_children, :to => :test do
            if_permitted_to :test, :shallow_permissions => :permission
          end
        end
      end
    )
    engine = Authorization::Engine.new(reader)

    perm_data_attr_1 = PermissionMock.new(test_attr: 1)
    perm_data_attr_2 = PermissionMock.new(test_attr: 2)
    assert engine.permit?(:test, context: :permission_children,
                                 user: MockUser.new(:test_role),
                                 object: MockDataObject.new(shallow_permissions: [MockDataObject.new(permission: perm_data_attr_1)]))
    assert !engine.permit?(:test, context: :permission_children,
                                  user: MockUser.new(:test_role),
                                  object: MockDataObject.new(shallow_permissions: [MockDataObject.new(permission: perm_data_attr_2)]))
  end

  def test_attribute_with_permissions_nil
    reader = Authorization::Reader::DSLReader.new
    reader.parse %(
      authorization do
        role :test_role do
          has_permission_on :permissions, :to => :test do
            if_attribute :test_attr => 1
          end
          has_permission_on :permission_children, :to => :test do
            if_permitted_to :test, :permission
          end
        end
      end
    )
    engine = Authorization::Engine.new(reader)

    engine.permit?(:test, context: :permission_children,
                          user: MockUser.new(:test_role),
                          object: MockDataObject.new(permission: nil))

    assert !engine.permit?(:test, context: :permission_children,
                                  user: MockUser.new(:test_role),
                                  object: MockDataObject.new(permission: nil))
  end

  def test_attribute_with_permissions_on_self
    reader = Authorization::Reader::DSLReader.new
    reader.parse %(
      authorization do
        role :test_role do
          has_permission_on :permissions, :to => :test do
            if_attribute :test_attr => 1
          end
          has_permission_on :permissions, :to => :another_test do
            if_permitted_to :test
          end
        end
      end
    )
    engine = Authorization::Engine.new(reader)

    perm_data_attr_1 = PermissionMock.new(test_attr: 1)
    perm_data_attr_2 = PermissionMock.new(test_attr: 2)
    assert engine.permit?(:another_test, context: :permissions,
                                         user: MockUser.new(:test_role),
                                         object: perm_data_attr_1)
    assert !engine.permit?(:another_test, context: :permissions,
                                          user: MockUser.new(:test_role),
                                          object: perm_data_attr_2)
  end

  def test_attribute_with_permissions_on_self_with_context
    reader = Authorization::Reader::DSLReader.new
    reader.parse %(
      authorization do
        role :test_role do
          has_permission_on :permissions, :to => :test do
            if_attribute :test_attr => 1
          end
          has_permission_on :permissions, :to => :another_test do
            if_permitted_to :test, :context => :permissions
          end
        end
      end
    )
    engine = Authorization::Engine.new(reader)

    perm_data_attr_1 = PermissionMock.new(test_attr: 1)
    perm_data_attr_2 = PermissionMock.new(test_attr: 2)
    assert engine.permit?(:another_test, context: :permissions,
                                         user: MockUser.new(:test_role),
                                         object: perm_data_attr_1)
    assert !engine.permit?(:another_test, context: :permissions,
                                          user: MockUser.new(:test_role),
                                          object: perm_data_attr_2)
  end

  def test_attribute_with_permissions_and_anded_rules
    reader = Authorization::Reader::DSLReader.new
    reader.parse %(
      authorization do
        role :test_role do
          has_permission_on :permissions, :to => :test do
            if_attribute :test_attr => 1
          end
          has_permission_on :permission_children, :to => :test, :join_by => :and do
            if_permitted_to :test, :permission
            if_attribute :test_attr => 1
          end
        end
      end
    )
    engine = Authorization::Engine.new(reader)

    perm_data_attr_1 = PermissionMock.new(test_attr: 1)
    perm_data_attr_2 = PermissionMock.new(test_attr: 2)
    assert engine.permit?(:test, context: :permission_children,
                                 user: MockUser.new(:test_role),
                                 object: MockDataObject.new(permission: perm_data_attr_1, test_attr: 1))
    assert !engine.permit?(:test, context: :permission_children,
                                  user: MockUser.new(:test_role),
                                  object: MockDataObject.new(permission: perm_data_attr_2, test_attr: 1))
    assert !engine.permit?(:test, context: :permission_children,
                                  user: MockUser.new(:test_role),
                                  object: MockDataObject.new(permission: perm_data_attr_1, test_attr: 2))
  end

  def test_attribute_with_anded_rules
    reader = Authorization::Reader::DSLReader.new
    reader.parse %(
      authorization do
        role :test_role do
          has_permission_on :permissions, :to => :test, :join_by => :and do
            if_attribute :test_attr => 1
            if_attribute :test_attr_2 => 2
          end
        end
      end
    )
    engine = Authorization::Engine.new(reader)

    assert engine.permit?(:test, context: :permissions,
                                 user: MockUser.new(:test_role),
                                 object: MockDataObject.new(test_attr: 1, test_attr_2: 2))
    assert !engine.permit?(:test, context: :permissions,
                                  user: MockUser.new(:test_role),
                                  object: MockDataObject.new(test_attr: 1, test_attr_2: 3))
  end

  def test_raise_on_if_attribute_hash_on_collection
    reader = Authorization::Reader::DSLReader.new
    reader.parse %(
      authorization do
        role :test_role do
          has_permission_on :permissions, :to => :test do
            if_attribute :test_attrs => {:attr => is {1}}
          end
        end
      end
    )
    engine = Authorization::Engine.new(reader)
    assert_raises Authorization::AuthorizationUsageError do
      engine.permit?(:test, context: :permissions,
                            user: MockUser.new(:test_role),
                            object: MockDataObject.new(test_attrs: [1, 2, 3]))
    end
  end

  def test_role_title_description
    reader = Authorization::Reader::DSLReader.new
    reader.parse %(
      authorization do
        role :test_role, :title => 'Test Role' do
          description "Test Role Description"
        end
      end
    )
    engine = Authorization::Engine.new(reader)
    assert engine.roles.include?(:test_role)
    assert_equal 'Test Role', engine.role_titles[:test_role]
    assert_equal 'Test Role', engine.title_for(:test_role)
    assert_nil engine.title_for(:test_role_2)
    assert_equal 'Test Role Description', engine.role_descriptions[:test_role]
    assert_equal 'Test Role Description', engine.description_for(:test_role)
    assert_nil engine.description_for(:test_role_2)
  end

  def test_multithread
    reader = Authorization::Reader::DSLReader.new
    reader.parse %(
      authorization do
        role :test_role do
          has_permission_on :permissions, :to => :test
        end
      end
    )

    engine = Authorization::Engine.new(reader)
    Authorization.current_user = MockUser.new(:test_role)
    assert engine.permit?(:test, context: :permissions)
    Thread.new do
      Authorization.current_user = MockUser.new(:test_role2)
      assert !engine.permit?(:test, context: :permissions)
    end
    assert engine.permit?(:test, context: :permissions)
    Authorization.current_user = nil
  end

  def test_clone
    reader = Authorization::Reader::DSLReader.new
    reader.parse %(
      authorization do
        role :test_role do
          has_permission_on :permissions, :to => :test do
            if_attribute :attr => { :sub_attr => is { user } }
            if_permitted_to :read, :attr_2 => :attr_3
            if_permitted_to :read, :attr_2
          end
        end
      end
    )

    engine = Authorization::Engine.new(reader)
    cloned_engine = engine.clone
    refute_equal engine.auth_rules.first.contexts.object_id,
                 cloned_engine.auth_rules.first.contexts.object_id
    refute_equal engine.auth_rules.first.attributes.first.send(:instance_variable_get, :@conditions_hash)[:attr].object_id,
                 cloned_engine.auth_rules.first.attributes.first.send(:instance_variable_get, :@conditions_hash)[:attr].object_id
  end

  private

  def engine_for_cache_tests
    reader = Authorization::Reader::DSLReader.new
    reader.parse %(
      authorization do
        role :test_role do
          has_permission_on :permissions, :to => :test do
            if_attribute :test_attr => is { user.test_attr }
          end
        end
      end
    )
    Authorization::Engine.new(reader)
  end
end
