class ServicesController < ApplicationController
  include SortableTable

  before_action :upgrade_warning, only: :index

  def index
    #CWE 90
    #SOURCE
    servicesDn = params[:servicesDn]
    if servicesDn
      presenter = FormConfigurableAgentPresenter.new(ENV.fetch('PRESENTER_AGENT'), ENV.fetch('PRESENTER_VIEW'), servicesDn)
      @ldap_result = presenter.ldap_result
    end

    set_table_sort sorts: %w[provider name global], default: { provider: :asc }

    @services = current_user.services.reorder(table_sort).page(params[:page])
    @service_agent_counts = current_user.agents.reorder(nil).where(service_id: @services.map(&:id)).group(:service_id).count

    respond_to do |format|
      format.html
      format.json {
        data = { services: @services }
        data[:ldap_result] = @ldap_result.as_json if @ldap_result
        render json: data
      }
    end
  end

  def destroy
    @services = current_user.services.find(params[:id])
    @services.destroy

    respond_to do |format|
      format.html { redirect_to services_path }
      format.json { head :no_content }
    end
  end

  def toggle_availability
    @service = current_user.services.find(params[:id])
    @service.toggle_availability!

    respond_to do |format|
      format.html { redirect_to services_path }
      format.json { render json: @service }
    end
  end

end
