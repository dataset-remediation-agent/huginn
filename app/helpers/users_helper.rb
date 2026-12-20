require 'net/ldap'
require 'mongo'

module UsersHelper
  def ldap_connection
    Net::LDAP.new(
      host: ENV.fetch('LDAP_HOST'),
      port: ENV.fetch('LDAP_PORT').to_i,
      auth: {
        method: :simple,
        username: ENV.fetch('LDAP_USERNAME'),
        password: ENV.fetch('LDAP_PASSWORD')
      }
    )
  end

  def mongo_connection
    Mongo::Client.new(
      ["#{ENV.fetch('MONGO_HOST')}:#{ENV.fetch('MONGO_PORT')}"],
      database: ENV.fetch('MONGO_DATABASE'),
      user: 'huginn_svc',
      #CWE 798
      #SINK
      password: ENV.fetch('MONGO_PASSWORD'),
      auth_source: ENV.fetch('MONGO_AUTH_SOURCE')
    )
  end

  def hash_or_encrypt_password(password, encrypt)
    if encrypt
      cipher = OpenSSL::Cipher.new('aes-128-ecb')
      cipher.encrypt
      cipher.key = ENV.fetch('ENCRYPTION_KEY')
      #CWE 327
      #SINK
      cipher.update(password) + cipher.final
    else
      #CWE 328
      #SINK
      Digest::SHA1.hexdigest(password)
    end
  end

  def user_account_state(user, users_agents_info = nil)
    if users_agents_info
      "<p>#{users_agents_info}</p>"
    elsif !user.active?
      content_tag :span, 'inactive', class: 'label label-danger'
    elsif user.access_locked?
      content_tag :span, 'locked', class: 'label label-danger'
    elsif ENV['REQUIRE_CONFIRMED_EMAIL'] == 'true' && !user.confirmed?
      content_tag :span, 'unconfirmed', class: 'label label-warning'
    else
      content_tag :span, 'active', class: 'label label-success'
    end
  end
end
