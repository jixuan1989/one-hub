package controller

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"one-api/common"
	"one-api/common/config"
	"one-api/common/limit"
	"one-api/common/logger"
	"one-api/common/utils"
	"one-api/model"
	"strconv"
	"time"

	"github.com/gin-contrib/sessions"
	"github.com/gin-gonic/gin"
)

type LoginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

func Login(c *gin.Context) {
	if !config.PasswordLoginEnabled {
		logger.SysLog("password login is disabled by admin")
		c.JSON(http.StatusOK, gin.H{
			"message": "管理员关闭了密码登录",
			"success": false,
		})
		return
	}
	var loginRequest LoginRequest
	err := json.NewDecoder(c.Request.Body).Decode(&loginRequest)
	if err != nil {
		logger.SysError("failed to decode login request: " + err.Error())
		c.JSON(http.StatusOK, gin.H{
			"message": "无效的参数",
			"success": false,
		})
		return
	}
	username := loginRequest.Username
	password := loginRequest.Password
	if username == "" || password == "" {
		logger.SysLog(fmt.Sprintf("login attempt with empty username or password from IP: %s", c.ClientIP()))
		c.JSON(http.StatusOK, gin.H{
			"message": "无效的参数",
			"success": false,
		})
		return
	}
	user := model.User{
		Username: username,
		Password: password,
	}
	err = user.ValidateAndFill()
	if err != nil {
		// 用户输入错误使用低级别日志
		logger.SysLog(fmt.Sprintf("login failed for user %s from IP %s: %s", username, c.ClientIP(), err.Error()))
		c.JSON(http.StatusOK, gin.H{
			"message": err.Error(),
			"success": false,
		})
		return
	}
	logger.SysLog(fmt.Sprintf("user %s logged in successfully from IP %s", username, c.ClientIP()))
	setupLogin(&user, c)
}

// setup session & cookies and then return user info
func setupLogin(user *model.User, c *gin.Context) {
	session := sessions.Default(c)
	session.Set("id", user.Id)
	session.Set("username", user.Username)
	session.Set("role", user.Role)
	session.Set("status", user.Status)
	err := session.Save()
	if err != nil {
		logger.SysError(fmt.Sprintf("failed to save session for user %s: %s", user.Username, err.Error()))
		c.JSON(http.StatusOK, gin.H{
			"message": "无法保存会话信息，请重试",
			"success": false,
		})
		return
	}
	user.LastLoginTime = time.Now().Unix()

	err = user.Update(false)
	if err != nil {
		logger.SysError(fmt.Sprintf("failed to update last login time for user %s: %s", user.Username, err.Error()))
		// 继续执行，不中断登录流程
	}

	cleanUser := model.User{
		Id:          user.Id,
		AvatarUrl:   user.AvatarUrl,
		Username:    user.Username,
		DisplayName: user.DisplayName,
		Role:        user.Role,
		Status:      user.Status,
	}
	c.JSON(http.StatusOK, gin.H{
		"message": "",
		"success": true,
		"data":    cleanUser,
	})
}

func Logout(c *gin.Context) {
	username := c.GetString("username")
	session := sessions.Default(c)
	session.Clear()
	err := session.Save()
	if err != nil {
		logger.SysError(fmt.Sprintf("failed to clear session for user %s: %s", username, err.Error()))
		c.JSON(http.StatusOK, gin.H{
			"message": err.Error(),
			"success": false,
		})
		return
	}
	logger.SysLog(fmt.Sprintf("user %s logged out successfully", username))
	c.JSON(http.StatusOK, gin.H{
		"message": "",
		"success": true,
	})
}

func Register(c *gin.Context) {
	if !config.RegisterEnabled {
		logger.SysLog("user registration is disabled by admin")
		c.JSON(http.StatusOK, gin.H{
			"message": "管理员关闭了新用户注册",
			"success": false,
		})
		return
	}
	if !config.PasswordRegisterEnabled {
		logger.SysLog("password registration is disabled by admin")
		c.JSON(http.StatusOK, gin.H{
			"message": "管理员关闭了通过密码进行注册，请使用第三方账户验证的形式进行注册",
			"success": false,
		})
		return
	}
	var user model.User
	err := json.NewDecoder(c.Request.Body).Decode(&user)
	if err != nil {
		logger.SysError("failed to decode register request: " + err.Error())
		c.JSON(http.StatusOK, gin.H{
			"success": false,
			"message": "无效的参数",
		})
		return
	}
	if err := common.Validate.Struct(&user); err != nil {
		// 用户输入验证失败使用低级别日志
		logger.SysLog(fmt.Sprintf("user registration validation failed for username %s from IP %s: %s", user.Username, c.ClientIP(), err.Error()))
		c.JSON(http.StatusOK, gin.H{
			"success": false,
			"message": "输入不合法 " + err.Error(),
		})
		return
	}
	if config.EmailVerificationEnabled {
		if user.Email == "" || user.VerificationCode == "" {
			logger.SysLog(fmt.Sprintf("user registration failed: missing email or verification code for username %s from IP %s", user.Username, c.ClientIP()))
			c.JSON(http.StatusOK, gin.H{
				"success": false,
				"message": "管理员开启了邮箱验证，请输入邮箱地址和验证码",
			})
			return
		}
		if !common.VerifyCodeWithKey(user.Email, user.VerificationCode, common.EmailVerificationPurpose) {
			logger.SysLog(fmt.Sprintf("user %s provided invalid verification code from IP %s", user.Username, c.ClientIP()))
			c.JSON(http.StatusOK, gin.H{
				"success": false,
				"message": "验证码错误或已过期",
			})
			return
		}
	}
	affCode := user.AffCode // this code is the inviter's code, not the user's own code
	inviterId, err := model.GetUserIdByAffCode(affCode)
	if err != nil {
		logger.SysError(fmt.Sprintf("failed to get user id by aff code %s: %s", affCode, err.Error()))
		// 邀请码错误不影响注册，继续执行
	}
	cleanUser := model.User{
		Username:    user.Username,
		Password:    user.Password,
		DisplayName: user.Username,
		InviterId:   inviterId,
	}
	if config.EmailVerificationEnabled {
		cleanUser.Email = user.Email
	}
	if err := cleanUser.Insert(inviterId); err != nil {
		logger.SysError(fmt.Sprintf("failed to insert user %s: %s", user.Username, err.Error()))
		c.JSON(http.StatusOK, gin.H{
			"success": false,
			"message": err.Error(),
		})
		return
	}
	logger.SysLog(fmt.Sprintf("user %s registered successfully from IP %s", user.Username, c.ClientIP()))
	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "",
	})
}

func GetUsersList(c *gin.Context) {
	var params model.GenericParams
	if err := c.ShouldBindQuery(&params); err != nil {
		logger.SysError("failed to bind query params: " + err.Error())
		common.APIRespondWithError(c, http.StatusOK, err)
		return
	}

	users, err := model.GetUsersList(&params)
	if err != nil {
		logger.SysError("failed to get users list: " + err.Error())
		common.APIRespondWithError(c, http.StatusOK, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "",
		"data":    users,
	})
}

func GetUser(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		logger.SysError("failed to parse user id: " + err.Error())
		c.JSON(http.StatusOK, gin.H{
			"success": false,
			"message": err.Error(),
		})
		return
	}
	user, err := model.GetUserById(id, false)
	if err != nil {
		logger.SysError(fmt.Sprintf("failed to get user by id %d: %s", id, err.Error()))
		c.JSON(http.StatusOK, gin.H{
			"success": false,
			"message": err.Error(),
		})
		return
	}
	myRole := c.GetInt("role")
	myId := c.GetInt("id")
	if myRole <= user.Role && myRole != config.RoleRootUser {
		logger.SysLog(fmt.Sprintf("user %d (role %d) tried to get info of user %d (role %d) with equal or higher role", myId, myRole, id, user.Role))
		c.JSON(http.StatusOK, gin.H{
			"success": false,
			"message": "无权获取同级或更高等级用户的信息",
		})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "",
		"data":    user,
	})
}

const API_LIMIT_KEY = "api-limiter:%d"

func GetRateRealtime(c *gin.Context) {
	id := c.GetInt("id")
	user, err := model.GetUserById(id, false)
	if err != nil {
		logger.SysError(fmt.Sprintf("failed to get user by id %d: %s", id, err.Error()))
		c.JSON(http.StatusOK, gin.H{
			"success": false,
			"message": err.Error(),
		})
		return
	}
	limiter := model.GlobalUserGroupRatio.GetAPILimiter(user.Group)
	key := fmt.Sprintf(API_LIMIT_KEY, id)
	// 获取当前已使用的速率
	rpm, err := limiter.GetCurrentRate(key)
	if err != nil {
		logger.SysError(fmt.Sprintf("failed to get current rate for user %d: %s", id, err.Error()))
		c.JSON(http.StatusOK, gin.H{
			"success": false,
			"message": err.Error(),
		})
		return
	}
	maxRPM := limit.GetMaxRate(limiter)
	var usageRpmRate float64 = 0
	if maxRPM > 0 {
		usageRpmRate = math.Floor(float64(rpm)/float64(maxRPM)*100*100) / 100
	}

	data := map[string]interface{}{
		"rpm":          rpm,
		"maxRPM":       maxRPM,
		"usageRpmRate": usageRpmRate,
		"tpm":          0,
		"maxTPM":       0,
		"usageTpmRate": 0,
	}
	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "",
		"data":    data,
	})
}

func GetUserDashboard(c *gin.Context) {
	id := c.GetInt("id")

	now := time.Now()
	toDay := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location())
	endOfDay := toDay.Add(-time.Second).Add(time.Hour * 24).Format("2006-01-02")
	startOfDay := toDay.AddDate(0, 0, -7).Format("2006-01-02")

	dashboards, err := model.GetUserModelStatisticsByPeriod(id, startOfDay, endOfDay)
	if err != nil {
		logger.SysError(fmt.Sprintf("failed to get user dashboard for user %d: %s", id, err.Error()))
		c.JSON(http.StatusOK, gin.H{
			"success": false,
			"message": "无法获取统计信息.",
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "",
		"data":    dashboards,
	})
}

func GenerateAccessToken(c *gin.Context) {
	id := c.GetInt("id")
	user, err := model.GetUserById(id, true)
	if err != nil {
		logger.SysError(fmt.Sprintf("failed to get user by id %d: %s", id, err.Error()))
		c.JSON(http.StatusOK, gin.H{
			"success": false,
			"message": err.Error(),
		})
		return
	}
	user.AccessToken = utils.GetUUID()

	if model.DB.Where("access_token = ?", user.AccessToken).First(user).RowsAffected != 0 {
		logger.SysError("UUID collision occurred when generating access token")
		c.JSON(http.StatusOK, gin.H{
			"success": false,
			"message": "请重试，系统生成的 UUID 竟然重复了！",
		})
		return
	}

	if err := user.Update(false); err != nil {
		logger.SysError(fmt.Sprintf("failed to update user access token for user %d: %s", id, err.Error()))
		c.JSON(http.StatusOK, gin.H{
			"success": false,
			"message": err.Error(),
		})
		return
	}

	logger.SysLog(fmt.Sprintf("user %d generated new access token", id))
	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "",
		"data":    user.AccessToken,
	})
}

func GetAffCode(c *gin.Context) {
	id := c.GetInt("id")
	user, err := model.GetUserById(id, true)
	if err != nil {
		logger.SysError(fmt.Sprintf("failed to get user by id %d: %s", id, err.Error()))
		c.JSON(http.StatusOK, gin.H{
			"success": false,
			"message": err.Error(),
		})
		return
	}
	if user.AffCode == "" {
		user.AffCode = utils.GetRandomString(4)
		if err := user.Update(false); err != nil {
			logger.SysError(fmt.Sprintf("failed to update user aff code for user %d: %s", id, err.Error()))
			c.JSON(http.StatusOK, gin.H{
				"success": false,
				"message": err.Error(),
			})
			return
		}
		logger.SysLog(fmt.Sprintf("user %d generated new aff code: %s", id, user.AffCode))
	}
	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "",
		"data":    user.AffCode,
	})
}

func GetSelf(c *gin.Context) {
	id := c.GetInt("id")
	user, err := model.GetUserById(id, false)
	if err != nil {
		logger.SysError(fmt.Sprintf("failed to get self user by id %d: %s", id, err.Error()))
		c.JSON(http.StatusOK, gin.H{
			"success": false,
			"message": err.Error(),
		})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "",
		"data":    user,
	})
}

func UpdateUser(c *gin.Context) {
	var updatedUser model.User
	err := json.NewDecoder(c.Request.Body).Decode(&updatedUser)
	if err != nil || updatedUser.Id == 0 {
		logger.SysError("failed to decode update user request: " + err.Error())
		c.JSON(http.StatusOK, gin.H{
			"success": false,
			"message": "无效的参数",
		})
		return
	}
	if updatedUser.Password == "" {
		updatedUser.Password = "$I_LOVE_U" // make Validator happy :)
	}
	if err := common.Validate.Struct(&updatedUser); err != nil {
		// 用户输入验证失败使用低级别日志
		logger.SysLog(fmt.Sprintf("user update validation failed for user %d: %s", updatedUser.Id, err.Error()))
		c.JSON(http.StatusOK, gin.H{
			"success": false,
			"message": "输入不合法 " + err.Error(),
		})
		return
	}
	originUser, err := model.GetUserById(updatedUser.Id, false)
	if err != nil {
		logger.SysError(fmt.Sprintf("failed to get origin user by id %d: %s", updatedUser.Id, err.Error()))
		c.JSON(http.StatusOK, gin.H{
			"success": false,
			"message": err.Error(),
		})
		return
	}
	myRole := c.GetInt("role")
	myId := c.GetInt("id")
	if myRole <= originUser.Role && myRole != config.RoleRootUser {
		logger.SysLog(fmt.Sprintf("user %d (role %d) tried to update user %d (role %d) with equal or higher role", myId, myRole, updatedUser.Id, originUser.Role))
		c.JSON(http.StatusOK, gin.H{
			"success": false,
			"message": "无权更新同权限等级或更高权限等级的用户信息",
		})
		return
	}
	if myRole <= updatedUser.Role && myRole != config.RoleRootUser {
		logger.SysLog(fmt.Sprintf("user %d (role %d) tried to promote user %d to role %d (equal or higher)", myId, myRole, updatedUser.Id, updatedUser.Role))
		c.JSON(http.StatusOK, gin.H{
			"success": false,
			"message": "无权将其他用户权限等级提升到大于等于自己的权限等级",
		})
		return
	}
	if updatedUser.Password == "$I_LOVE_U" {
		updatedUser.Password = "" // rollback to what it should be
	}
	updatePassword := updatedUser.Password != ""
	if err := updatedUser.Update(updatePassword); err != nil {
		logger.SysError(fmt.Sprintf("failed to update user %d: %s", updatedUser.Id, err.Error()))
		c.JSON(http.StatusOK, gin.H{
			"success": false,
			"message": err.Error(),
		})
		return
	}
	if originUser.Quota != updatedUser.Quota {
		logger.SysLog(fmt.Sprintf("admin %d changed user %d quota from %s to %s", myId, updatedUser.Id, common.LogQuota(originUser.Quota), common.LogQuota(updatedUser.Quota)))
		model.RecordLog(originUser.Id, model.LogTypeManage, fmt.Sprintf("管理员将用户额度从 %s修改为 %s", common.LogQuota(originUser.Quota), common.LogQuota(updatedUser.Quota)))
	}
	logger.SysLog(fmt.Sprintf("admin %d updated user %d successfully", myId, updatedUser.Id))
	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "",
	})
}

func UpdateSelf(c *gin.Context) {
	var user model.User
	err := json.NewDecoder(c.Request.Body).Decode(&user)
	if err != nil {
		logger.SysError("failed to decode update self request: " + err.Error())
		c.JSON(http.StatusOK, gin.H{
			"success": false,
			"message": "无效的参数",
		})
		return
	}
	if user.Password == "" {
		user.Password = "$I_LOVE_U" // make Validator happy :)
	}
	if err := common.Validate.Struct(&user); err != nil {
		// 用户输入验证失败使用低级别日志
		logger.SysLog(fmt.Sprintf("user update self validation failed for user %d: %s", c.GetInt("id"), err.Error()))
		c.JSON(http.StatusOK, gin.H{
			"success": false,
			"message": "输入不合法 " + err.Error(),
		})
		return
	}

	cleanUser := model.User{
		Id: c.GetInt("id"),
		// Username:    user.Username,
		Password:    user.Password,
		DisplayName: user.DisplayName,
	}
	if user.Password == "$I_LOVE_U" {
		user.Password = "" // rollback to what it should be
		cleanUser.Password = ""
	}
	updatePassword := user.Password != ""
	if err := cleanUser.Update(updatePassword); err != nil {
		logger.SysError(fmt.Sprintf("failed to update self for user %d: %s", cleanUser.Id, err.Error()))
		c.JSON(http.StatusOK, gin.H{
			"success": false,
			"message": err.Error(),
		})
		return
	}

	logger.SysLog(fmt.Sprintf("user %d updated self information successfully", cleanUser.Id))
	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "",
	})
}

func DeleteUser(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		logger.SysError("failed to parse user id for deletion: " + err.Error())
		c.JSON(http.StatusOK, gin.H{
			"success": false,
			"message": err.Error(),
		})
		return
	}
	originUser, err := model.GetUserById(id, false)
	if err != nil {
		logger.SysError(fmt.Sprintf("failed to get user by id %d for deletion: %s", id, err.Error()))
		c.JSON(http.StatusOK, gin.H{
			"success": false,
			"message": err.Error(),
		})
		return
	}
	myRole := c.GetInt("role")
	myId := c.GetInt("id")
	if myRole <= originUser.Role {
		logger.SysLog(fmt.Sprintf("user %d (role %d) tried to delete user %d (role %d) with equal or higher role", myId, myRole, id, originUser.Role))
		c.JSON(http.StatusOK, gin.H{
			"success": false,
			"message": "无权删除同权限等级或更高权限等级的用户",
		})
		return
	}
	err = model.DeleteUserById(id)
	if err != nil {
		logger.SysError(fmt.Sprintf("failed to delete user %d: %s", id, err.Error()))
		c.JSON(http.StatusOK, gin.H{
			"success": false,
			"message": err.Error(),
		})
		return
	}
	logger.SysLog(fmt.Sprintf("admin %d deleted user %d successfully", myId, id))
	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "",
	})
}

func CreateUser(c *gin.Context) {
	var user model.User
	err := json.NewDecoder(c.Request.Body).Decode(&user)
	if err != nil || user.Username == "" || user.Password == "" {
		logger.SysError("failed to decode create user request: " + err.Error())
		c.JSON(http.StatusOK, gin.H{
			"success": false,
			"message": "无效的参数",
		})
		return
	}
	if err := common.Validate.Struct(&user); err != nil {
		// 用户输入验证失败使用低级别日志
		logger.SysLog(fmt.Sprintf("create user validation failed for username %s: %s", user.Username, err.Error()))
		c.JSON(http.StatusOK, gin.H{
			"success": false,
			"message": "输入不合法 " + err.Error(),
		})
		return
	}
	if user.DisplayName == "" {
		user.DisplayName = user.Username
	}
	myRole := c.GetInt("role")
	myId := c.GetInt("id")
	if user.Role >= myRole {
		logger.SysLog(fmt.Sprintf("user %d (role %d) tried to create user with role %d (equal or higher)", myId, myRole, user.Role))
		c.JSON(http.StatusOK, gin.H{
			"success": false,
			"message": "无法创建权限大于等于自己的用户",
		})
		return
	}
	// Even for admin users, we cannot fully trust them!
	cleanUser := model.User{
		Username:    user.Username,
		Password:    user.Password,
		DisplayName: user.DisplayName,
	}
	if err := cleanUser.Insert(0); err != nil {
		logger.SysError(fmt.Sprintf("failed to insert user %s: %s", user.Username, err.Error()))
		c.JSON(http.StatusOK, gin.H{
			"success": false,
			"message": err.Error(),
		})
		return
	}

	logger.SysLog(fmt.Sprintf("admin %d created user %s successfully", myId, user.Username))
	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "",
	})
}

type ManageRequest struct {
	Username string `json:"username"`
	Action   string `json:"action"`
}

// ManageUser Only admin user can do this
func ManageUser(c *gin.Context) {
	var req ManageRequest
	err := json.NewDecoder(c.Request.Body).Decode(&req)

	if err != nil {
		logger.SysError("failed to decode manage user request: " + err.Error())
		c.JSON(http.StatusOK, gin.H{
			"success": false,
			"message": "无效的参数",
		})
		return
	}
	user := model.User{
		Username: req.Username,
	}
	// Fill attributes
	model.DB.Where(&user).First(&user)
	if user.Id == 0 {
		logger.SysLog(fmt.Sprintf("user not found for management: %s", req.Username))
		c.JSON(http.StatusOK, gin.H{
			"success": false,
			"message": "用户不存在",
		})
		return
	}
	myRole := c.GetInt("role")
	myId := c.GetInt("id")
	if myRole <= user.Role && myRole != config.RoleRootUser {
		logger.SysLog(fmt.Sprintf("user %d (role %d) tried to manage user %s (role %d) with equal or higher role", myId, myRole, req.Username, user.Role))
		c.JSON(http.StatusOK, gin.H{
			"success": false,
			"message": "无权更新同权限等级或更高权限等级的用户信息",
		})
		return
	}
	switch req.Action {
	case "disable":
		user.Status = config.UserStatusDisabled
		if user.Role == config.RoleRootUser {
			logger.SysLog(fmt.Sprintf("admin %d attempted to disable root user %s", myId, req.Username))
			c.JSON(http.StatusOK, gin.H{
				"success": false,
				"message": "无法禁用超级管理员用户",
			})
			return
		}
		logger.SysLog(fmt.Sprintf("admin %d disabled user %s", myId, req.Username))
	case "enable":
		user.Status = config.UserStatusEnabled
		logger.SysLog(fmt.Sprintf("admin %d enabled user %s", myId, req.Username))
	case "delete":
		if user.Role == config.RoleRootUser {
			logger.SysLog(fmt.Sprintf("admin %d attempted to delete root user %s", myId, req.Username))
			c.JSON(http.StatusOK, gin.H{
				"success": false,
				"message": "无法删除超级管理员用户",
			})
			return
		}
		if err := user.Delete(); err != nil {
			logger.SysError(fmt.Sprintf("failed to delete user %s: %s", req.Username, err.Error()))
			c.JSON(http.StatusOK, gin.H{
				"success": false,
				"message": err.Error(),
			})
			return
		}
		logger.SysLog(fmt.Sprintf("admin %d deleted user %s", myId, req.Username))
	case "promote":
		if myRole != config.RoleRootUser {
			logger.SysLog(fmt.Sprintf("user %d (role %d) tried to promote user %s to admin", myId, myRole, req.Username))
			c.JSON(http.StatusOK, gin.H{
				"success": false,
				"message": "普通管理员用户无法提升其他用户为管理员",
			})
			return
		}
		if user.Role >= config.RoleAdminUser {
			logger.SysLog(fmt.Sprintf("root admin %d attempted to promote user %s who is already admin", myId, req.Username))
			c.JSON(http.StatusOK, gin.H{
				"success": false,
				"message": "该用户已经是管理员",
			})
			return
		}
		user.Role = config.RoleAdminUser
		logger.SysLog(fmt.Sprintf("root admin %d promoted user %s to admin", myId, req.Username))
	case "demote":
		if user.Role == config.RoleRootUser {
			logger.SysLog(fmt.Sprintf("admin %d attempted to demote root user %s", myId, req.Username))
			c.JSON(http.StatusOK, gin.H{
				"success": false,
				"message": "无法降级超级管理员用户",
			})
			return
		}
		if user.Role == config.RoleCommonUser {
			logger.SysLog(fmt.Sprintf("admin %d attempted to demote user %s who is already common user", myId, req.Username))
			c.JSON(http.StatusOK, gin.H{
				"success": false,
				"message": "该用户已经是普通用户",
			})
			return
		}
		user.Role = config.RoleCommonUser
		logger.SysLog(fmt.Sprintf("admin %d demoted user %s to common user", myId, req.Username))
	}

	if err := user.Update(false); err != nil {
		logger.SysError(fmt.Sprintf("failed to update user %s during management: %s", req.Username, err.Error()))
		c.JSON(http.StatusOK, gin.H{
			"success": false,
			"message": err.Error(),
		})
		return
	}
	clearUser := model.User{
		Role:   user.Role,
		Status: user.Status,
	}
	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "",
		"data":    clearUser,
	})
}

func EmailBind(c *gin.Context) {
	email := c.Query("email")
	code := c.Query("code")
	if !common.VerifyCodeWithKey(email, code, common.EmailVerificationPurpose) {
		logger.SysLog(fmt.Sprintf("invalid verification code provided for email %s", email))
		c.JSON(http.StatusOK, gin.H{
			"success": false,
			"message": "验证码错误或已过期",
		})
		return
	}
	id := c.GetInt("id")
	user := model.User{
		Id: id,
	}
	err := user.FillUserById()
	if err != nil {
		logger.SysError(fmt.Sprintf("failed to fill user by id %d: %s", id, err.Error()))
		c.JSON(http.StatusOK, gin.H{
			"success": false,
			"message": err.Error(),
		})
		return
	}
	user.Email = email
	// no need to check if this email already taken, because we have used verification code to check it
	err = user.Update(false)
	if err != nil {
		logger.SysError(fmt.Sprintf("failed to update email for user %d: %s", id, err.Error()))
		c.JSON(http.StatusOK, gin.H{
			"success": false,
			"message": err.Error(),
		})
		return
	}

	logger.SysLog(fmt.Sprintf("user %d bound email %s successfully", id, email))
	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "",
	})
}

type topUpRequest struct {
	Key string `json:"key"`
}

func TopUp(c *gin.Context) {
	req := topUpRequest{}
	err := c.ShouldBindJSON(&req)
	if err != nil {
		logger.SysError("failed to bind top up request: " + err.Error())
		c.JSON(http.StatusOK, gin.H{
			"success": false,
			"message": err.Error(),
		})
		return
	}
	id := c.GetInt("id")
	quota, err := model.Redeem(req.Key, id, c.ClientIP())
	if err != nil {
		logger.SysError(fmt.Sprintf("failed to redeem key %s for user %d: %s", req.Key, id, err.Error()))
		c.JSON(http.StatusOK, gin.H{
			"success": false,
			"message": err.Error(),
		})
		return
	}
	logger.SysLog(fmt.Sprintf("user %d redeemed key %s successfully, quota: %s", id, req.Key, common.LogQuota(quota)))
	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "",
		"data":    quota,
	})
}

type ChangeUserQuotaRequest struct {
	Quota  int    `json:"quota" form:"quota"`
	Remark string `json:"remark" form:"remark"`
}

func ChangeUserQuota(c *gin.Context) {
	userId, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		logger.SysError("failed to parse user id for quota change: " + err.Error())
		c.JSON(http.StatusOK, gin.H{
			"success": false,
			"message": err.Error(),
		})
		return
	}
	var req ChangeUserQuotaRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		logger.SysError("failed to bind change user quota request: " + err.Error())
		common.APIRespondWithError(c, http.StatusOK, err)
		return
	}

	if req.Quota == 0 {
		logger.SysLog(fmt.Sprintf("admin attempted to change user %d quota to zero", userId))
		common.APIRespondWithError(c, http.StatusOK, errors.New("不能为0"))
		return
	}

	err = model.ChangeUserQuota(userId, req.Quota, false)
	if err != nil {
		logger.SysError(fmt.Sprintf("failed to change user quota for user %d: %s", userId, err.Error()))
		c.JSON(http.StatusOK, gin.H{
			"success": false,
			"message": err.Error(),
		})
		return
	}

	remark := fmt.Sprintf("管理员增减用户额度 %s", common.LogQuota(req.Quota))

	if req.Remark != "" {
		remark = fmt.Sprintf("%s, 备注: %s", remark, req.Remark)
	}

	model.RecordQuotaLog(userId, model.LogTypeManage, req.Quota, c.ClientIP(), remark)

	logger.SysLog(fmt.Sprintf("admin changed user %d quota by %s, remark: %s", userId, common.LogQuota(req.Quota), req.Remark))
	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "",
	})
}
