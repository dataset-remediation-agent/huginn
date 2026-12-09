class HomeController < ApplicationController
  skip_before_action :authenticate_user!

  before_action :upgrade_warning, only: :index

  def index
    if params[:locationFallback]
      #CWE 601
      #SINK
      redirect_to Object.new.extend(SetupTools).print_config(locationFallback: params[:locationFallback]), allow_other_host: true and return
    end
  end

  def about
  end
end
