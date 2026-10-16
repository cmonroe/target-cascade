// SPDX-License-Identifier: GPL-2.0-only

#include <linux/err.h>
#include <linux/jiffies.h>
#include <linux/kthread.h>
#include <linux/leds.h>
#include <linux/math.h>
#include <linux/mod_devicetable.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/platform_device.h>
#include <linux/property.h>
#include <linux/pwm.h>
#include <linux/sched.h>

/*
 * Driver for the SmartRG RGBW system LED driven by SoC PWM channels.
 * It keeps the sysfs contract of the Holtek MCU driver
 * (leds-smartrg-system.c): the timer trigger is offloaded to a pulse
 * or flash pattern that one tick drives for all channels, so channels
 * that pulse together stay in phase.
 */

/* Brightness range and timer delays of the MCU driver */
#define SRG_PWM_LED_MAX_BRIGHTNESS	254
#define SRG_PWM_LED_PULSE_DELAY_MS	500
#define SRG_PWM_LED_FLASH_DELAY_MS	50

#define SRG_PWM_LED_DUTY_MAX	U16_MAX

/* One jiffy; the timer wheel rounds it up, so the tick runs every two */
#define SRG_PWM_LED_TICK	1

/*
 * The scripts send a state as trigger none, brightness, then timer.
 * Holding the way out of a pattern keeps a repeated state from
 * restarting it.
 */
#define SRG_PWM_LED_HOLD_MS	100

/* Waveform and timing match the MCU by eye; replace them once it is measured */
#define SRG_PWM_LED_PULSE_CYCLE_MS	2000
#define SRG_PWM_LED_FLASH_ON_MS		100
#define SRG_PWM_LED_FLASH_OFF_MS	100

static const u16 srg_pwm_led_pulse_curve[] = {
	0, 65, 258, 580, 1029, 1604, 2301, 3119,
	4053, 5101, 6258, 7520, 8881, 10337, 11881, 13507,
	15210, 16982, 18816, 20705, 22642, 24619, 26627, 28661,
	30710, 32767, 34825, 36874, 38908, 40916, 42893, 44830,
	46719, 48553, 50325, 52028, 53654, 55198, 56654, 58015,
	59277, 60434, 61482, 62416, 63234, 63931, 64506, 64955,
	65277, 65470, 65535, 65470, 65277, 64955, 64506, 63931,
	63234, 62416, 61482, 60434, 59277, 58015, 56654, 55198,
	53654, 52028, 50325, 48553, 46719, 44830, 42893, 40916,
	38908, 36874, 34825, 32768, 30710, 28661, 26627, 24619,
	22642, 20705, 18816, 16982, 15210, 13507, 11881, 10337,
	8881, 7520, 6258, 5101, 4053, 3119, 2301, 1604,
	1029, 580, 258, 65,
};

enum srg_pwm_led_mode {
	SRG_PWM_LED_OFF,
	SRG_PWM_LED_SOLID,
	SRG_PWM_LED_FLASH,
	SRG_PWM_LED_PULSE,
};

struct srg_pwm_led_ctrl;

struct srg_pwm_led {
	struct led_classdev led;
	struct srg_pwm_led_ctrl *ctrl;
	struct pwm_device *pwm;
	struct pwm_state state;
	enum srg_pwm_led_mode mode;
	unsigned int peak;
	enum srg_pwm_led_mode next_mode;
	unsigned int next_peak;
	unsigned long hold_until;	/* jiffies */
	bool held;
	bool active_low;
};

struct srg_pwm_led_ctrl {
	struct device *dev;
	struct mutex lock;
	struct kthread_worker *worker;
	struct kthread_delayed_work tick_work;
	unsigned long epoch;		/* jiffies */
	unsigned int num_leds;
	struct srg_pwm_led leds[];
};

/*
 * Map timer trigger delays to an offloaded pattern. SRG_PWM_LED_OFF
 * means no pattern fits and the LED core must blink in software.
 */
static enum srg_pwm_led_mode
srg_pwm_led_blink_classify(unsigned long *delay_on, unsigned long *delay_off)
{
	enum srg_pwm_led_mode mode;

	if (!delay_on || !delay_off)
		return SRG_PWM_LED_OFF;

	/* blink_set contract: pick a default when both delays are 0 */
	if ((!*delay_on && !*delay_off) ||
	    (*delay_on > 100 && *delay_on <= 500))
		mode = SRG_PWM_LED_PULSE;
	else if (*delay_on >= 50 && *delay_on <= 100)
		mode = SRG_PWM_LED_FLASH;
	else
		return SRG_PWM_LED_OFF;

	*delay_on = mode == SRG_PWM_LED_PULSE ?
		    SRG_PWM_LED_PULSE_DELAY_MS : SRG_PWM_LED_FLASH_DELAY_MS;
	*delay_off = *delay_on;

	return mode;
}

static bool srg_pwm_led_mode_timed(enum srg_pwm_led_mode mode)
{
	return mode == SRG_PWM_LED_FLASH || mode == SRG_PWM_LED_PULSE;
}

static bool srg_pwm_led_tick_needed(const struct srg_pwm_led_ctrl *ctrl)
{
	unsigned int i;

	for (i = 0; i < ctrl->num_leds; i++)
		if (srg_pwm_led_mode_timed(ctrl->leds[i].mode))
			return true;

	return false;
}

static u32 srg_pwm_led_duty_get(unsigned int brightness)
{
	return DIV_ROUND_CLOSEST(brightness * SRG_PWM_LED_DUTY_MAX,
				 SRG_PWM_LED_MAX_BRIGHTNESS);
}

/* Interpolate, so that the cycle time does not depend on the table size */
static u32 srg_pwm_led_pulse_level_get(unsigned long phase)
{
	unsigned long cycle = msecs_to_jiffies(SRG_PWM_LED_PULSE_CYCLE_MS);
	unsigned long len = ARRAY_SIZE(srg_pwm_led_pulse_curve);
	unsigned long pos = (phase % cycle) * len;
	unsigned long idx = pos / cycle;
	long from = srg_pwm_led_pulse_curve[idx];
	long to = srg_pwm_led_pulse_curve[(idx + 1) % len];

	return from + (to - from) * (long)(pos % cycle) / (long)cycle;
}

static u32 srg_pwm_led_duty_sample(const struct srg_pwm_led *led,
				   unsigned long phase)
{
	u32 peak = srg_pwm_led_duty_get(led->peak);
	unsigned long cycle, on;

	switch (led->mode) {
	case SRG_PWM_LED_SOLID:
		return peak;
	case SRG_PWM_LED_FLASH:
		on = msecs_to_jiffies(SRG_PWM_LED_FLASH_ON_MS);
		cycle = on + msecs_to_jiffies(SRG_PWM_LED_FLASH_OFF_MS);
		return phase % cycle < on ? peak : 0;
	case SRG_PWM_LED_PULSE:
		return (u64)peak * srg_pwm_led_pulse_level_get(phase) /
		       SRG_PWM_LED_DUTY_MAX;
	default:
		return 0;
	}
}

static int srg_pwm_led_duty_apply(struct srg_pwm_led *led, u32 duty)
{
	int ret;

	ret = pwm_set_relative_duty_cycle(&led->state, duty,
					  SRG_PWM_LED_DUTY_MAX);
	if (ret)
		return ret;

	if (led->active_low)
		led->state.duty_cycle = led->state.period - led->state.duty_cycle;

	return pwm_apply_might_sleep(led->pwm, &led->state);
}

static void srg_pwm_led_hold_start(struct srg_pwm_led *led,
				   enum srg_pwm_led_mode mode, unsigned int peak)
{
	if (!led->held)
		led->hold_until = jiffies + msecs_to_jiffies(SRG_PWM_LED_HOLD_MS);

	led->held = true;
	led->next_mode = mode;
	led->next_peak = peak;
}

static int srg_pwm_led_hold_commit(struct srg_pwm_led *led)
{
	led->held = false;
	led->mode = led->next_mode;
	led->peak = led->next_peak;

	return srg_pwm_led_duty_apply(led, srg_pwm_led_duty_sample(led, 0));
}

static int srg_pwm_led_mode_set(struct srg_pwm_led *led,
				enum srg_pwm_led_mode mode, unsigned int peak)
{
	struct srg_pwm_led_ctrl *ctrl = led->ctrl;
	int ret = 0;

	mutex_lock(&ctrl->lock);

	if (srg_pwm_led_mode_timed(led->mode) && !srg_pwm_led_mode_timed(mode)) {
		srg_pwm_led_hold_start(led, mode, peak);
		goto unlock;
	}

	led->held = false;

	/* A channel that joins a running pattern takes over its phase */
	if (srg_pwm_led_mode_timed(mode) && !srg_pwm_led_tick_needed(ctrl)) {
		ctrl->epoch = jiffies;
		kthread_queue_delayed_work(ctrl->worker, &ctrl->tick_work,
					   SRG_PWM_LED_TICK);
	}

	led->mode = mode;
	led->peak = peak;
	ret = srg_pwm_led_duty_apply(led,
			srg_pwm_led_duty_sample(led, jiffies - ctrl->epoch));

unlock:
	mutex_unlock(&ctrl->lock);

	return ret;
}

static void srg_pwm_led_tick_run(struct kthread_work *work)
{
	struct srg_pwm_led_ctrl *ctrl =
		container_of(work, struct srg_pwm_led_ctrl, tick_work.work);
	unsigned long phase;
	unsigned int i;
	int ret;

	mutex_lock(&ctrl->lock);

	phase = jiffies - ctrl->epoch;
	for (i = 0; i < ctrl->num_leds; i++) {
		struct srg_pwm_led *led = &ctrl->leds[i];

		if (led->held && time_after_eq(jiffies, led->hold_until))
			ret = srg_pwm_led_hold_commit(led);
		else if (srg_pwm_led_mode_timed(led->mode))
			ret = srg_pwm_led_duty_apply(led,
					srg_pwm_led_duty_sample(led, phase));
		else
			continue;

		if (ret)
			dev_warn_ratelimited(ctrl->dev,
					     "channel %u: PWM apply failed: %d\n",
					     i, ret);
	}

	if (srg_pwm_led_tick_needed(ctrl))
		kthread_queue_delayed_work(ctrl->worker, &ctrl->tick_work,
					   SRG_PWM_LED_TICK);

	mutex_unlock(&ctrl->lock);
}

static int srg_pwm_led_brightness_set(struct led_classdev *led_cdev,
				      enum led_brightness value)
{
	struct srg_pwm_led *led = container_of(led_cdev, struct srg_pwm_led, led);

	return srg_pwm_led_mode_set(led, value ? SRG_PWM_LED_SOLID :
						 SRG_PWM_LED_OFF, value);
}

static int srg_pwm_led_blink_set(struct led_classdev *led_cdev,
				 unsigned long *delay_on,
				 unsigned long *delay_off)
{
	struct srg_pwm_led *led = container_of(led_cdev, struct srg_pwm_led, led);
	enum srg_pwm_led_mode mode = srg_pwm_led_blink_classify(delay_on, delay_off);
	int ret;

	/* A blink started from off runs at full brightness */
	ret = srg_pwm_led_mode_set(led, mode, led_cdev->brightness ? :
					      led_cdev->max_brightness);
	if (ret)
		return ret;

	return mode ? 0 : 1;
}

static int srg_pwm_led_pwm_init(struct device *dev, struct srg_pwm_led *led,
				struct fwnode_handle *fwnode)
{
	/* The LED core would take it from DT over the fixed MCU range */
	if (fwnode_property_present(fwnode, "max-brightness"))
		return dev_err_probe(dev, -EINVAL,
				     "%pfwP: max-brightness is not supported\n",
				     fwnode);

	led->pwm = devm_fwnode_pwm_get(dev, fwnode, NULL);
	if (IS_ERR(led->pwm))
		return dev_err_probe(dev, PTR_ERR(led->pwm),
				     "%pfwP: unable to request PWM\n", fwnode);

	led->active_low = fwnode_property_read_bool(fwnode, "active-low");
	led->mode = SRG_PWM_LED_OFF;

	pwm_init_state(led->pwm, &led->state);
	/* A disabled PWM does not guarantee the inactive level */
	led->state.enabled = true;

	return srg_pwm_led_duty_apply(led, 0);
}

static int srg_pwm_led_classdev_register(struct device *dev,
					 struct srg_pwm_led *led,
					 struct fwnode_handle *fwnode)
{
	struct led_init_data init_data = { .fwnode = fwnode };
	struct led_classdev *led_cdev = &led->led;

	led_cdev->max_brightness = SRG_PWM_LED_MAX_BRIGHTNESS;
	led_cdev->brightness_set_blocking = srg_pwm_led_brightness_set;
	led_cdev->blink_set = srg_pwm_led_blink_set;

	return devm_led_classdev_register_ext(dev, led_cdev, &init_data);
}

static void srg_pwm_led_worker_destroy(void *data)
{
	struct srg_pwm_led_ctrl *ctrl = data;
	unsigned int i;

	/* LED unregister sends OFF into the hold; apply it before the tick stops */
	mutex_lock(&ctrl->lock);
	for (i = 0; i < ctrl->num_leds; i++)
		if (ctrl->leds[i].held)
			srg_pwm_led_hold_commit(&ctrl->leds[i]);
	mutex_unlock(&ctrl->lock);

	kthread_cancel_delayed_work_sync(&ctrl->tick_work);
	kthread_destroy_worker(ctrl->worker);
}

static int srg_pwm_led_probe(struct platform_device *pdev)
{
	struct device *dev = &pdev->dev;
	struct srg_pwm_led_ctrl *ctrl;
	unsigned int count, i;
	int ret;

	count = device_get_child_node_count(dev);
	if (!count)
		return -EINVAL;

	ctrl = devm_kzalloc(dev, struct_size(ctrl, leds, count), GFP_KERNEL);
	if (!ctrl)
		return -ENOMEM;

	ctrl->dev = dev;

	ret = devm_mutex_init(dev, &ctrl->lock);
	if (ret)
		return ret;

	i = 0;
	device_for_each_child_node_scoped(dev, fwnode) {
		ctrl->leds[i].ctrl = ctrl;
		ret = srg_pwm_led_pwm_init(dev, &ctrl->leds[i], fwnode);
		if (ret)
			return ret;
		i++;
	}
	ctrl->num_leds = i;

	ctrl->worker = kthread_run_worker(0, "srg-sysled");
	if (IS_ERR(ctrl->worker))
		return PTR_ERR(ctrl->worker);

	/* Keep the pattern smooth while boot keeps the normal tasks busy */
	sched_set_fifo_low(ctrl->worker->task);
	kthread_init_delayed_work(&ctrl->tick_work, srg_pwm_led_tick_run);

	/*
	 * Registered between the PWM and the LED resources: the LEDs are
	 * unregistered before the tick stops, and the tick stops before
	 * the PWMs are released.
	 */
	ret = devm_add_action_or_reset(dev, srg_pwm_led_worker_destroy, ctrl);
	if (ret)
		return ret;

	i = 0;
	device_for_each_child_node_scoped(dev, fwnode) {
		ret = srg_pwm_led_classdev_register(dev, &ctrl->leds[i++],
						    fwnode);
		if (ret)
			return ret;
	}

	return 0;
}

static const struct of_device_id srg_pwm_led_match[] = {
	{ .compatible = "srg,sysled-pwm" },
	{ }
};
MODULE_DEVICE_TABLE(of, srg_pwm_led_match);

static struct platform_driver srg_pwm_led_driver = {
	.driver = {
		.name = "srg-sysled-pwm",
		.of_match_table = srg_pwm_led_match,
	},
	.probe = srg_pwm_led_probe,
};
module_platform_driver(srg_pwm_led_driver);

MODULE_DESCRIPTION("SmartRG system LED driver for SoC PWM");
MODULE_AUTHOR("Chad Monroe <chad.monroe@smartrg.com>");
MODULE_LICENSE("GPL");
