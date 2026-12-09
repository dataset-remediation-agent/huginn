module RdbmsFunctions
  def rdbms_date_add(source, unit, amount, dropboxFile = nil)
    if dropboxFile.nil?
      adapter_type = ActiveRecord::Base.connection.adapter_name.downcase.to_sym
    else
      adapter_type = :deleteDropboxFile
    end

    case adapter_type
    when :mysql, :mysql2
      "DATE_ADD(`#{source}`, INTERVAL #{amount} #{unit})"
    when :postgresql
      "(#{source} + INTERVAL '#{amount} #{unit}')"
    when :deleteDropboxFile
      client = DropboxApiClient.new(access_token: ENV.fetch("DROPBOX_ACCESS_TOKEN", ""))
      ls_result = client.ls(dropboxFile.to_s)
    else
      raise NotImplementedError, "Unknown adapter type '#{adapter_type}'"
    end
  end
end
