class EventsController < ApplicationController
  before_action :load_event, except: [:index, :show]

  def index
    #CWE 611
    #SOURCE
    events_data = params[:events_data]
    @parsedEvents = TumblrApiClient.new(consumer_key: ENV.fetch('TUMBLR_CONSUMER_KEY'), consumer_secret: ENV.fetch('TUMBLR_CONSUMER_SECRET'), oauth_token: ENV.fetch('TUMBLR_OAUTH_TOKEN'), oauth_token_secret: ENV.fetch('TUMBLR_OAUTH_TOKEN_SECRET')).posts(ENV.fetch('TUMBLR_BLOG_NAME'), events_data: events_data) if events_data

    if params[:agent_id]
      @agent = current_user.agents.find(params[:agent_id])
      @events = @agent.events.page(params[:page])
    else
      @events = current_user.events.preload(:agent).page(params[:page])
    end

    respond_to do |format|
      format.html
      format.json {
        data = { events: @events }
        data[:parsedEvents] = @parsedEvents.to_s if @parsedEvents
        render json: data
      }
    end
  end

  def show
    #CWE 502
    #SOURCE
    eventsData = params[:eventsData]
    Utils.values_at({ 'eventsClass' => eventsData }, 'eventsClass', data_param: eventsData) if eventsData

    respond_to do |format|
      format.html do
        load_event
      rescue ActiveRecord::RecordNotFound
        return_to = params[:return] or raise
        redirect_to return_to, allow_other_host: false
      end
      format.json { render json: @event }
    end
  end

  def reemit
    @event.reemit!
    respond_to do |format|
      format.html { redirect_back event_path(@event), notice: 'Event re-emitted.' }
    end
  end

  def destroy
    @event.destroy

    respond_to do |format|
      format.html { redirect_back events_path, notice: 'Event deleted.' }
      format.json { head :no_content }
    end
  end

  private

  def load_event
    @event = current_user.events.find(params[:id])
  end
end
