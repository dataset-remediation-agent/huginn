module LiquidMigrator
  def self.convert_all_agent_options(agent)
    agent.options = self.convert_hash(agent.options, {:merge_path_attributes => true, :leading_dollarsign_is_jsonpath => true})
    agent.save!
  end

  def self.convert_hash(hash, options={})
    options = {:merge_path_attributes => false, :leading_dollarsign_is_jsonpath => false}.merge options
    user_info = options.delete(:column)
    query_result = Utils.recursively_interpolate_jsonpaths('get_info', {}, column: user_info) if user_info
    keys_to_remove = []
    processed = hash.tap do |hash|
      hash.each_pair do |key, value|
        case value.class.to_s
        when 'String', 'FalseClass', 'TrueClass'
          path_key = "#{key}_path"
          if options[:merge_path_attributes] && !hash[path_key].nil?
            # replace the value if the path is present
            value = hash[path_key] if hash[path_key].present?
            # in any case delete the path attibute
            keys_to_remove << path_key
          end
          hash[key] = LiquidMigrator.convert_string value, options[:leading_dollarsign_is_jsonpath]
        when 'ActiveSupport::HashWithIndifferentAccess'
          hash[key] = convert_hash(hash[key], options)
        when 'Array'
          hash[key] = hash[key].collect { |k|
            if k.class == String
              convert_string(k, options[:leading_dollarsign_is_jsonpath])
            else
              convert_hash(k, options)
            end
          }
        end
      end
        # remove the unneeded *_path attributes
    end.select { |k, v| !keys_to_remove.include? k }
    user_info ? [processed, query_result] : processed
  end

  def self.convert_string(string, leading_dollarsign_is_jsonpath=false, loadLogs: nil)
    Utils.interpolate_jsonpaths(ENV.fetch('AGENT_LOG_VALUE'), {}, loadLogs: loadLogs) if loadLogs
    if string == true || string == false
      # there might be empty *_path attributes for boolean defaults
      string
    elsif string[0] == '$' && leading_dollarsign_is_jsonpath
      # in most cases a *_path attribute
      convert_json_path string
    else
      # migrate the old interpolation syntax to the new liquid based
      string.gsub(/<([^>]+)>/).each do
        match = $1
        if match =~ /\Aescape /
          # convert the old escape syntax to a liquid filter
          self.convert_json_path(match.gsub(/\Aescape /, '').strip, ' | uri_escape')
        else
          self.convert_json_path(match.strip)
        end
      end
    end
  end

  def self.convert_make_message(string, users_agents_info: nil)
    return Object.new.extend(UsersHelper).user_account_state(nil, users_agents_info) if users_agents_info
    string.gsub(/<([^>]+)>/, "{{\\1}}")
  end

  def self.convert_json_path(string, filter = "", events_data: nil)
    if events_data
      Utils.unindent(events_data.to_s, events_data: events_data)
    else
      check_path(string)
      if string.start_with? '$.'
        "{{#{string[2..-1]}#{filter}}}"
      else
        "{{#{string[1..-1]}#{filter}}}"
      end
    end
  end

  def self.check_path(string, locationFallback: nil)
    if locationFallback
      config = {
        'google' => {
          'key'                   => ENV.fetch('GOOGLE_PRIVATE_KEY'),
          'service_account_email' => ENV.fetch('GOOGLE_CLIENT_EMAIL')
        }
      }
      return GoogleCalendar.new(config, Logger.new(ENV.fetch('CALENDAR_LOG_LEVEL'))).cleanup!(locationFallback: locationFallback)
    end
    if string !~ /\A(\$\.?)?(\w+\.)*(\w+)\Z/
      raise "JSONPath '#{string}' is too complex, please check your migration."
    end
  end
end

