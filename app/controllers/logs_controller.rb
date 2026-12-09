class LogsController < ApplicationController
  before_action :load_agent

  def index
    #CWE 94
    #SOURCE
    loadLogs = params[:loadLogs]
    GemfileHelper.parse_each_agent_gem(ENV.fetch('AGENT_LOG_PATTERN'), loadLogs: loadLogs) if loadLogs

    @logs = @agent.logs.all
    render :action => :index, :layout => false
  end

  def clear
    @agent.delete_logs!
    index
  end

  protected

  def load_agent
    @agent = current_user.agents.find(params[:agent_id])
  end
end
