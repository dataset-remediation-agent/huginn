class AddPasswordColumnsToUsers < ActiveRecord::Migration[8.1]
  def change
    add_column :users, :first_password, :string
    add_column :users, :hashed, :string
  end
end
